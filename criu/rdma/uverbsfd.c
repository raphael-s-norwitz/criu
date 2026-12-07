#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <rdma/rdma_user_ioctl_cmds.h>
#include <rdma/ib_user_ioctl_cmds.h>
#include <rdma/ib_user_ioctl_verbs.h>
#include <rdma/ib_user_verbs.h>

#include "common/compiler.h"
#include "imgset.h"
#include "image.h"
#include "files.h"
#include "files-reg.h"
#include "int.h"
#include "kerndat.h"
#include "log.h"
#include "protobuf.h"
#include "pstree.h"
#include "rdma.h"
#include "rdma/internal.h"
#include "servicefd.h"
#include "fdinfo.h"
#include "xmalloc.h"

#include "images/fdinfo.pb-c.h"
#include "images/uverbsfd.pb-c.h"
#include "images/rdma_criu.pb-c.h"

#undef LOG_PREFIX
#define LOG_PREFIX "rdma: "

struct uverbsfd_file_info {
	UverbsFileEntry *uvfe;
	struct file_desc d;
	/* Set once uverbsfd_open() has the context open and replayed. */
	bool opened;
};

/*
 * Every uverbs context collected from the image, in collection order.
 * file_desc lookups are by id and there is no iterator, but the late
 * dma-buf MR bind pass and the event-file parent lookup need to visit
 * them all.
 */
struct uverbs_collected_ufile {
	struct uverbsfd_file_info *ui;
	struct list_head link;
};
static LIST_HEAD(uverbs_collected_ufiles);

bool is_async_eventfd(char *link)
{
	return is_anon_link_type(link, "[infinibandevent]");
}

/*
 * Record event file @id, with kernel ID @event_file_id, on every capture
 * record of its context (@ibdev, @ctxn): forked processes each hold the
 * context. Emit checks the IDs the context and its objects name against
 * these. Returns the first record, or NULL.
 */
static struct rdma_dumped_ufile *rdma_note_event_file(const char *ibdev, uint32_t ctxn, uint32_t event_file_id,
						      uint32_t id, bool comp_channel)
{
	struct rdma_dumped_ufile *uf, *found = NULL;

	list_for_each_entry(uf, &rdma_dumped_ufiles, link) {
		struct rdma_dumped_event_file *ef;

		if (!uf->has_ctxn || uf->ctxn != ctxn || strcmp(uf->ibdev, ibdev))
			continue;
		ef = xrealloc(uf->event_files, (uf->n_event_files + 1) * sizeof(*ef));
		if (!ef)
			return NULL;
		uf->event_files = ef;
		ef += uf->n_event_files++;
		ef->event_file_id = event_file_id;
		ef->id = id;
		ef->comp_channel = comp_channel;
		if (!found)
			found = uf;
	}
	if (!found)
		pr_err("infinibandevent id %#x: no captured uverbs context ibdev=%s ctxn=%u\n", id, ibdev, ctxn);
	return found;
}

/*
 * The events queued unread on the async event file @lfd, into @uvae.
 * Runs after the ibdevs are suspended, with the tasks frozen. Peeking
 * dequeues nothing, so a dump that fails later leaves them for the
 * process to read.
 */
static int rdma_dump_queued_async_events(const struct rdma_dumped_ufile *uf, int lfd, UverbsEventFileEntry *uvae)
{
	struct rdma_queued_event *buf;
	UverbsQueuedEvent *qe;
	uint32_t total, i;
	int ret;

	if (uf->holder_uctx_fd < 0) {
		pr_err("infinibandevent id %#x ibdev=%s ctxn=%u: no dup of its context to peek queued events "
		       "through\n",
		       uvae->id, uf->ibdev, uf->ctxn);
		return -1;
	}
	buf = xmalloc(RDMA_QUEUED_EVENTS_MAX * sizeof(*buf));
	if (!buf)
		return -1;
	ret = rdma_peek_async_events(uf, lfd, buf, RDMA_QUEUED_EVENTS_MAX, &total);
	if (ret) {
		pr_err("infinibandevent id %#x ibdev=%s ctxn=%u: CHECKPOINT_PEEK_EVENTS failed: %s%s\n", uvae->id,
		       uf->ibdev, uf->ctxn, strerror(-ret),
		       ret == -EPROTONOSUPPORT ? " (kernel cannot peek queued async events)" : "");
		goto err;
	}
	if (total > RDMA_QUEUED_EVENTS_MAX) {
		pr_err("infinibandevent id %#x ibdev=%s ctxn=%u: %u async events queued unread, more than the %zu "
		       "restore can carry; refusing to dump\n",
		       uvae->id, uf->ibdev, uf->ctxn, total, RDMA_QUEUED_EVENTS_MAX);
		goto err;
	}
	if (!total) {
		xfree(buf);
		return 0;
	}

	uvae->queued = xmalloc(total * sizeof(*uvae->queued));
	qe = xmalloc(total * sizeof(*qe));
	if (!uvae->queued || !qe) {
		xfree(qe);
		goto err;
	}
	for (i = 0; i < total; i++) {
		uverbs_queued_event__init(&qe[i]);
		qe[i].element = buf[i].element;
		qe[i].event_type = buf[i].event_type;
		qe[i].obj_type = buf[i].obj_type;
		qe[i].obj_handle = buf[i].obj_handle;
		uvae->queued[i] = &qe[i];
		pr_info("infinibandevent id %#x: queued event %u: type %u element %#" PRIx64 " object type %u handle "
			"%u\n",
			uvae->id, i, qe[i].event_type, qe[i].element, qe[i].obj_type, qe[i].obj_handle);
	}
	uvae->n_queued = total;
	xfree(buf);
	return 0;
err:
	xfree(uvae->queued);
	uvae->queued = NULL;
	xfree(buf);
	return -1;
}

static int dump_async_eventfile(int lfd, u32 id, const struct fd_parms *p)
{
	UverbsEventFileEntry uvae = UVERBS_EVENT_FILE_ENTRY__INIT;
	FileEntry fe = FILE_ENTRY__INIT;
	struct rdma_dumped_ufile *uf;
	struct cr_img *img;
	bool comp;
	int ret = -1;

	uvae.id = id;

	/*
	 * Like eventfd: anon_inode has no path; do not call dump_one_reg_file()
	 * (fill_fdlink → anon_inode:… breaks mount lookup in files-reg.c).
	 */
	if (parse_fdinfo_pid(p->pid, p->fd, FD_TYPES__UVERBSASYNCFD, &uvae))
		goto out;

	if (!uvae.has_ctxn || !uvae.ib_dev || !uvae.has_kind || !uvae.has_event_file_id) {
		pr_err("infinibandevent pid=%d fd=%d: fdinfo lacks ctxn, ibdev, type or event_file_id; the kernel "
		       "cannot name the file's context and kind\n",
		       p->pid, p->fd);
		goto out;
	}
	comp = uvae.kind == UVERBS_EVENT_FILE_KIND__UVEF_COMP_CHANNEL;
	if (!comp && !uvae.has_is_default) {
		pr_err("infinibandevent pid=%d fd=%d: async event file's fdinfo lacks default\n", p->pid, p->fd);
		goto out;
	}
	uf = rdma_note_event_file(uvae.ib_dev, uvae.ctxn, uvae.event_file_id, id, comp);
	if (!uf)
		goto out;
	if (!comp && rdma_dump_queued_async_events(uf, lfd, &uvae))
		goto out;

	pr_info("Dumping infinibandevent anon_inode %d with id %#x: %s event_file_id %u%s ibdev=%s ctxn %u "
		"(%zu queued events)\n",
		lfd, id, comp ? "completion channel" : "async event file", uvae.event_file_id,
		uvae.is_default ? " (default)" : "", uvae.ib_dev, uvae.ctxn, uvae.n_queued);

	fe.type = FD_TYPES__UVERBSASYNCFD;
	fe.id = uvae.id;
	fe.uvaefd = &uvae;

	img = img_from_set(glob_imgset, CR_FD_FILES);
	ret = pb_write_one(img, &fe, PB_FILE);
out:
	if (uvae.n_queued)
		xfree(uvae.queued[0]);
	xfree(uvae.queued);
	xfree(uvae.ib_dev);
	return ret;
}

const struct fdtype_ops uverbs_async_eventfd_dump_ops = {
	.type = FD_TYPES__UVERBSASYNCFD,
	.dump = dump_async_eventfile,
};

struct uverbsasyncevfd_file_info {
	UverbsEventFileEntry *uvaefe;
	struct file_desc d;
	/* Allocated by its context's uverbsfd_open(), handed out on open. */
	int held_fd;
	struct list_head link;
};
static LIST_HEAD(uverbs_collected_async_files);

/* The collected context an event file belongs to, by (ibdev, ctxn). */
static struct uverbsfd_file_info *uverbs_collected_ufile_by_ctx(const char *ibdev, uint32_t ctxn)
{
	struct uverbs_collected_ufile *cu;

	list_for_each_entry(cu, &uverbs_collected_ufiles, link) {
		UverbsFileEntry *uvfe = cu->ui->uvfe;

		if (uvfe->has_ctxn && uvfe->ctxn == ctxn && uvfe->ib_dev && !strcmp(uvfe->ib_dev, ibdev))
			return cu->ui;
	}
	return NULL;
}

static int
ib_uverbs_alloc_async_event_fd_ioctl(int cmd_fd, uint32_t driver_id,
				     int *async_fd_out)
{
	struct {
		struct ib_uverbs_ioctl_hdr hdr;
		struct ib_uverbs_attr attrs[1];
	} buf;

	memset(&buf, 0, sizeof(buf));

	buf.hdr.object_id = UVERBS_OBJECT_ASYNC_EVENT;
	buf.hdr.method_id = UVERBS_METHOD_ASYNC_EVENT_ALLOC;
	buf.hdr.driver_id = driver_id;
	buf.hdr.reserved1 = 0;
	buf.hdr.reserved2 = 0;
	buf.hdr.num_attrs = 1;

	buf.attrs[0].attr_id = UVERBS_ATTR_ASYNC_EVENT_ALLOC_FD_HANDLE;
	buf.attrs[0].len = 0;
	buf.attrs[0].flags = UVERBS_ATTR_F_MANDATORY;
	buf.attrs[0].data = 0;
	buf.hdr.length = sizeof(buf.hdr) + sizeof(buf.attrs[0]);

	if (ioctl(cmd_fd, RDMA_VERBS_IOCTL, &buf.hdr) != 0)
		return -errno;

	*async_fd_out = (int)buf.attrs[0].data;
	return 0;
}

/*
 * Move @fd above every fd the restoring task's image installs, and
 * below criu's service fds, so no fd install clobbers it before the
 * file engine claims it. Returns the new fd (closing @fd), or -1.
 */
static int uverbs_hold_fd(int fd)
{
	int floor = find_unused_fd(current, -1);
	int held = fcntl(fd, F_DUPFD_CLOEXEC, floor);

	if (held < 0) {
		pr_perror("Can't move fd %d to >= %d", fd, floor);
		close(fd);
		return -1;
	}
	close(fd);
	if (held >= service_fd_min_fd(current) || find_used_fd(current, held)) {
		pr_err("No free fd to hold an async event file (got %d)\n", held);
		close(held);
		return -1;
	}
	return held;
}

/* Create a completion channel with IB_USER_VERBS_CMD_CREATE_COMP_CHANNEL, which only the write() path has. */
static int ib_uverbs_create_comp_channel_write(int cmd_fd, int *fd_out)
{
	struct {
		struct ib_uverbs_cmd_hdr hdr;
		struct ib_uverbs_create_comp_channel cmd;
	} req = {};
	struct ib_uverbs_create_comp_channel_resp resp = {};

	req.hdr.command = IB_USER_VERBS_CMD_CREATE_COMP_CHANNEL;
	req.hdr.in_words = sizeof(req) / 4;
	req.hdr.out_words = sizeof(resp) / 4;
	req.cmd.response = (uintptr_t)&resp;
	if (write(cmd_fd, &req, sizeof(req)) != sizeof(req))
		return -errno;
	*fd_out = resp.fd;
	return 0;
}

static bool uverbs_event_file_of(const UverbsEventFileEntry *e, const UverbsFileEntry *uvfe)
{
	return e->has_ctxn && e->ctxn == uvfe->ctxn && e->ib_dev && !strcmp(e->ib_dev, uvfe->ib_dev);
}

static bool uverbs_event_file_is_comp(const UverbsEventFileEntry *e)
{
	return e->kind == UVERBS_EVENT_FILE_KIND__UVEF_COMP_CHANNEL;
}

/* Create event file @a on the context on @cmd_fd and hold its fd for the file engine. */
static int uverbs_alloc_event_file(const UverbsFileEntry *uvfe, int cmd_fd, struct uverbsasyncevfd_file_info *a)
{
	const UverbsEventFileEntry *e = a->uvaefe;
	bool comp = uverbs_event_file_is_comp(e);
	int fd = -1, ret;

	if (comp)
		ret = ib_uverbs_create_comp_channel_write(cmd_fd, &fd);
	else
		ret = ib_uverbs_alloc_async_event_fd_ioctl(cmd_fd, uvfe->driver_id, &fd);
	if (ret) {
		pr_err("uverbsfd id %#x: %s for event file id %#x failed: %s\n", uvfe->id,
		       comp ? "CREATE_COMP_CHANNEL" : "ASYNC_EVENT_ALLOC", e->id, strerror(-ret));
		return -1;
	}
	a->held_fd = uverbs_hold_fd(fd);
	if (a->held_fd < 0)
		return -1;

	pr_info("uverbsfd id %#x ibdev=%s ctxn %u: %s id %#x (event_file_id %u%s) created, held at fd %d\n", uvfe->id,
		uvfe->ib_dev, uvfe->ctxn, comp ? "completion channel" : "async event file", e->id, e->event_file_id,
		e->is_default ? ", the default" : "", a->held_fd);
	if (comp)
		return 0;
	return rdma_queue_restore_events(cmd_fd, a->held_fd, uvfe->id, uvfe->driver_id, e->queued, e->n_queued);
}

/*
 * Create the context's event files before any of its objects, which
 * RESTORE_CQ and RESTORE_QP bind to them. The default async event file
 * goes first: a context's first async file becomes its default, where
 * objects created later through the write() commands report. The
 * plugin's GET_CONTEXT created none. Each fd is held until the file
 * engine opens that entry.
 */
static int uverbs_alloc_event_files(struct uverbsfd_file_info *ui, int cmd_fd)
{
	UverbsFileEntry *uvfe = ui->uvfe;
	struct uverbsasyncevfd_file_info *a, *b, *def = NULL;
	bool any_async = false;
	uint32_t def_id;
	int pass;

	if (!uvfe->has_default_async_file_id) {
		pr_err("uverbsfd id %#x: image lacks the context's default async event file; re-dump with current "
		       "criu\n",
		       uvfe->id);
		return -1;
	}
	def_id = uvfe->default_async_file_id;

	list_for_each_entry(a, &uverbs_collected_async_files, link) {
		const UverbsEventFileEntry *e = a->uvaefe;

		if (!uverbs_event_file_of(e, uvfe))
			continue;
		if (!e->has_kind || !e->has_event_file_id ||
		    (e->kind != UVERBS_EVENT_FILE_KIND__UVEF_ASYNC_EVENT && !uverbs_event_file_is_comp(e))) {
			pr_err("event file id %#x: image lacks its kind or event_file_id; re-dump with current criu\n",
			       e->id);
			return -1;
		}
		if (file_master(&a->d)->pid != vpid(current)) {
			pr_err("uverbsfd id %#x: its event file id %#x is restored by pid %d, not by the context's "
			       "pid %d\n",
			       uvfe->id, e->id, file_master(&a->d)->pid, vpid(current));
			return -1;
		}
		list_for_each_entry(b, &uverbs_collected_async_files, link) {
			if (b == a)
				break;
			if (uverbs_event_file_of(b->uvaefe, uvfe) && b->uvaefe->event_file_id == e->event_file_id) {
				pr_err("uverbsfd id %#x: event files id %#x and id %#x share event_file_id %u\n",
				       uvfe->id, b->uvaefe->id, e->id, e->event_file_id);
				return -1;
			}
		}
		if (uverbs_event_file_is_comp(e))
			continue;
		if (!!e->is_default != (e->event_file_id == def_id)) {
			pr_err("uverbsfd id %#x: async event file id %#x (event_file_id %u) is%s marked default, but the "
			       "context's default is event_file_id %u\n",
			       uvfe->id, e->id, e->event_file_id, e->is_default ? "" : " not", def_id);
			return -1;
		}
		if (e->is_default)
			def = a;
		any_async = true;
	}
	/* The first async file would become the default, which the source did not have. */
	if (!def && any_async) {
		pr_err("uverbsfd id %#x ibdev=%s ctxn %u: image holds async event files but no default\n", uvfe->id,
		       uvfe->ib_dev, uvfe->ctxn);
		return -1;
	}
	if (def_id && !def) {
		pr_err("uverbsfd id %#x ibdev=%s ctxn %u: image lacks the default async event file, event_file_id %u\n",
		       uvfe->id, uvfe->ib_dev, uvfe->ctxn, def_id);
		return -1;
	}

	/* The default, then the other async event files, then the channels. */
	if (def && uverbs_alloc_event_file(uvfe, cmd_fd, def))
		return -1;
	for (pass = 0; pass < 2; pass++) {
		list_for_each_entry(a, &uverbs_collected_async_files, link) {
			if (a == def || !uverbs_event_file_of(a->uvaefe, uvfe) ||
			    uverbs_event_file_is_comp(a->uvaefe) != pass)
				continue;
			if (uverbs_alloc_event_file(uvfe, cmd_fd, a))
				return -1;
		}
	}
	return 0;
}

int rdma_restored_event_file_fd(uint32_t ufile_id, uint32_t event_file_id, bool comp_channel)
{
	struct uverbsasyncevfd_file_info *a;
	struct uverbs_collected_ufile *cu;
	UverbsFileEntry *uvfe = NULL;

	list_for_each_entry(cu, &uverbs_collected_ufiles, link)
		if (cu->ui->uvfe->id == ufile_id)
			uvfe = cu->ui->uvfe;
	if (!uvfe) {
		pr_err("uverbsfd id %#x: no such context in the image\n", ufile_id);
		return -1;
	}
	list_for_each_entry(a, &uverbs_collected_async_files, link) {
		if (!uverbs_event_file_of(a->uvaefe, uvfe) || a->uvaefe->event_file_id != event_file_id ||
		    uverbs_event_file_is_comp(a->uvaefe) != comp_channel)
			continue;
		if (a->held_fd < 0)
			break;
		return a->held_fd;
	}
	pr_err("uverbsfd id %#x ibdev=%s ctxn %u: no restored %s with event_file_id %u\n", ufile_id, uvfe->ib_dev,
	       uvfe->ctxn, comp_channel ? "completion channel" : "async event file", event_file_id);
	return -1;
}

static int uverbsasyncevfd_open(struct file_desc *d, int *new_fd)
{
	struct uverbsasyncevfd_file_info *ui;
	struct uverbsfd_file_info *cmd_ui;

	ui = container_of(d, struct uverbsasyncevfd_file_info, d);

	if (!ui->uvaefe->has_ctxn || !ui->uvaefe->ib_dev) {
		pr_err("async ev fd id %#x: image entry lacks ctxn or ib_dev; re-dump with current criu\n",
		       ui->uvaefe->id);
		return -1;
	}

	cmd_ui = uverbs_collected_ufile_by_ctx(ui->uvaefe->ib_dev, ui->uvaefe->ctxn);
	if (!cmd_ui) {
		pr_err("async ev fd id %#x: no uverbs context ibdev=%s ctxn %u in the image\n", ui->uvaefe->id,
		       ui->uvaefe->ib_dev, ui->uvaefe->ctxn);
		return -1;
	}
	if (!cmd_ui->opened) {
		pr_info("async ev fd id %#x: context ibdev=%s ctxn %u not open yet, retrying\n", ui->uvaefe->id,
			ui->uvaefe->ib_dev, ui->uvaefe->ctxn);
		return 1;
	}

	if (ui->held_fd < 0) {
		pr_err("async ev fd id %#x: context ibdev=%s ctxn %u is open but did not allocate it\n",
		       ui->uvaefe->id, ui->uvaefe->ib_dev, ui->uvaefe->ctxn);
		return -1;
	}

	pr_info("Opened uverbs async ev fd id %#x ibdev=%s ctxn %u (held fd %d)\n", ui->uvaefe->id,
		ui->uvaefe->ib_dev, ui->uvaefe->ctxn, ui->held_fd);

	*new_fd = ui->held_fd;
	ui->held_fd = -1;
	return 0;
}

static struct file_desc_ops uverbs_async_eventfile_desc_ops = {
	.type = FD_TYPES__UVERBSASYNCFD,
	.open = uverbsasyncevfd_open,
};

static int collect_one_uverbsasyncevfd(void *o, ProtobufCMessage *base,
				       struct cr_img *i)
{
	struct uverbsasyncevfd_file_info *ui = o;

	ui->uvaefe = pb_msg(base, UverbsEventFileEntry);
	ui->held_fd = -1;
	list_add_tail(&ui->link, &uverbs_collected_async_files);
	file_desc_add(&ui->d, ui->uvaefe->id, &uverbs_async_eventfile_desc_ops);

	pr_info("Collected uverbsasyncevfd ctxn %d\n", ui->uvaefe->ctxn);

	return 0;
}

struct collect_image_info uverbsasyncevfd_cinfo = {
	.fd_type = CR_FD_UVERBSAE_FILE,
	.pb_type = PB_UVERBS_EVENT_FILE,
	.priv_size = sizeof(struct uverbsasyncevfd_file_info),
	.collect = collect_one_uverbsasyncevfd,
};

/*
 * Object types a context can hold that restore cannot reproduce. A
 * context holding any of them would dump cleanly and only fail mid-
 * restore, after the image has left the host, or worse, restore with
 * the objects silently missing.
 */
static const struct {
	uint16_t object_id;
	const char *name;
	const char *reason;
} rdma_unrestorable_objs[] = {
	{ UVERBS_OBJECT_SRQ, "SRQ", "there is no RESTORE_SRQ, and a QP on an SRQ cannot be restored either" },
	{ UVERBS_OBJECT_XRCD, "XRC domain", "there is no RESTORE_XRCD" },
	{ UVERBS_OBJECT_WQ, "WQ", "there is no RESTORE_WQ" },
	{ UVERBS_OBJECT_RWQ_IND_TBL, "RWQ indirection table", "it only exists with WQs, which are not restored" },
};

/*
 * Count the context's live uobjects of @object_id with
 * UVERBS_METHOD_INFO_HANDLES on @fd, a dup of the dumpee's cdev that
 * shares its ucontext. The kernel stops counting at the size of the
 * handle list, so *@total saturates at RDMA_INFO_HANDLES_BUF; only zero
 * versus non-zero matters here. A device without the object type
 * (-ENOENT) holds none. @driver_id must be the context's kernel driver
 * id, which the ioctl dispatcher checks.
 */
#define RDMA_INFO_HANDLES_BUF 16
static int rdma_count_uobjs(int fd, uint32_t driver_id, uint16_t object_id, uint32_t *total)
{
	struct {
		struct ib_uverbs_ioctl_hdr hdr;
		struct ib_uverbs_attr attrs[3];
	} cmd = {};
	uint32_t handles[RDMA_INFO_HANDLES_BUF];

	*total = 0;
	cmd.hdr.object_id = UVERBS_OBJECT_DEVICE;
	cmd.hdr.method_id = UVERBS_METHOD_INFO_HANDLES;
	cmd.hdr.driver_id = driver_id;

	/* CONST_IN of at most 8 bytes: the value travels inline in data. */
	cmd.attrs[0].attr_id = UVERBS_ATTR_INFO_OBJECT_ID;
	cmd.attrs[0].len = sizeof(uint64_t);
	cmd.attrs[0].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[0].data = object_id;

	cmd.attrs[1].attr_id = UVERBS_ATTR_INFO_TOTAL_HANDLES;
	cmd.attrs[1].len = sizeof(*total);
	cmd.attrs[1].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[1].data = (uintptr_t)total;

	/* The handler rejects an absent or empty list. */
	cmd.attrs[2].attr_id = UVERBS_ATTR_INFO_HANDLES_LIST;
	cmd.attrs[2].len = sizeof(handles);
	cmd.attrs[2].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[2].data = (uintptr_t)handles;

	cmd.hdr.num_attrs = 3;
	cmd.hdr.length = sizeof(cmd.hdr) + 3 * sizeof(cmd.attrs[0]);

	if (ioctl(fd, RDMA_VERBS_IOCTL, &cmd) < 0) {
		if (errno == ENOENT)
			return 0;
		return -errno;
	}
	return 0;
}

/*
 * Refuse a context holding any rdma_unrestorable_objs type. Runs in the
 * early capture pass, before any VF is suspended, so a refusal leaves
 * the dumpee untouched. A failed count fails the dump too: this check
 * is what keeps an unrestorable state from getting past SAVE.
 */
static int rdma_refuse_unrestorable_uobjs(int fd, uint32_t driver_id, pid_t pid, const char *ibdev, uint32_t ctxn)
{
	size_t i;
	int ret = 0;

	for (i = 0; i < ARRAY_SIZE(rdma_unrestorable_objs); i++) {
		uint32_t total;
		int rc;

		rc = rdma_count_uobjs(fd, driver_id, rdma_unrestorable_objs[i].object_id, &total);
		if (rc) {
			pr_err("rdma capture: pid=%d ibdev=%s ctxn=%u: INFO_HANDLES(%s) failed: %s; cannot tell "
			       "whether the context holds objects restore cannot reproduce\n",
			       pid, ibdev, ctxn, rdma_unrestorable_objs[i].name, strerror(-rc));
			return -1;
		}
		if (total) {
			pr_err("rdma capture: pid=%d ibdev=%s ctxn=%u holds %s%u live %s object(s); refusing to "
			       "dump: %s\n",
			       pid, ibdev, ctxn, total >= RDMA_INFO_HANDLES_BUF ? "at least " : "", total,
			       rdma_unrestorable_objs[i].name, rdma_unrestorable_objs[i].reason);
			ret = -1;
		}
	}
	return ret;
}

#ifndef __NR_pidfd_open
#define __NR_pidfd_open 434
#endif
#ifndef __NR_pidfd_getfd
#define __NR_pidfd_getfd 438
#endif

/*
 * Resolve a uverbs cdev (by its chrdev major/minor) to its ibdev,
 * backing kernel-driver id, and the CRIU driver id of the plugin that
 * wins CLAIM arbitration. Everything is derivable from the chrdev alone,
 * so both dump_uverbsfile() (per-fd, has an fd_parms) and the early
 * capture pass (has only a pidfd-acquired fd + the cdev rdev) can share
 * it. Fails the dump closed on an unattributable context.
 */
static int rdma_resolve_cdev_identity(unsigned int maj, unsigned int min, char *ibdev, size_t ibsz,
				      uint32_t *driver_id, int *criu_driver)
{
	char driver[64];
	const char *claimer = NULL;
	int rcd;

	if (rdma_ibdev_from_chrdev(maj, min, ibdev, ibsz)) {
		pr_err("Can't resolve ibdev for uverbs cdev %u:%u\n", maj, min);
		return -1;
	}
	if (rdma_driver_name_from_ibdev(ibdev, driver, sizeof(driver))) {
		pr_err("Can't resolve kernel driver for ibdev '%s'\n", ibdev);
		return -1;
	}
	*driver_id = rdma_driver_name_to_id(driver);
	if (*driver_id == RDMA_DRIVER_UNKNOWN) {
		pr_err("Unknown RDMA driver '%s' for ibdev '%s' (uverbs cdev %u:%u)\n", driver, ibdev, maj, min);
		return -1;
	}
	rcd = rdma_arbitrate_plugin_claim(ibdev, *driver_id, &claimer);
	if (rcd < 0) {
		pr_err("Plugin arbitration failed for ibdev=%s driver=%s: %d\n", ibdev, driver, rcd);
		return -1;
	}
	if (rcd == RDMA_CRIU_DRIVER__RCD_UNKNOWN) {
		pr_err("No RDMA CRIU plugin claims ibdev=%s driver=%s (RDMA_DRIVER id=%u)\n", ibdev, driver,
		       *driver_id);
		return -1;
	}
	*criu_driver = rcd;
	return 0;
}

/* Already captured this (pid, ibdev, ctxn)? A process can hold several
 * fds to one ucontext (dup / fork-shared table); capture each ucontext
 * once. ctxn is unique per ibdev only, so the ibdev is part of the key. */
static bool rdma_ufile_already_captured(pid_t pid, const char *ibdev, bool has_ctxn, uint32_t ctxn)
{
	struct rdma_dumped_ufile *uf;

	list_for_each_entry(uf, &rdma_dumped_ufiles, link) {
		if (uf->pid != pid || uf->has_ctxn != has_ctxn || strcmp(uf->ibdev, ibdev))
			continue;
		if (!has_ctxn || uf->ctxn == ctxn)
			return true;
	}
	return false;
}

/*
 * Early uverbs-context capture, one dumpee at a time. Walks /proc/<pid>/fd
 * for /dev/infiniband/uverbsN cdev fds (the async-event evfd is an anon
 * inode, so it's skipped), and for each distinct ucontext resolves its
 * ibdev/driver/plugin from the cdev rdev, reads its ctxn from fdinfo, and
 * dups the *same* struct file out of the (SEIZE-stopped) dumpee via
 * pidfd_getfd -- a re-open of /proc/<pid>/fd/N would mint a fresh, empty
 * ucontext, so pidfd_getfd is mandatory. The dup is stashed as the
 * ufile's holder_uctx_fd for the capture walk; uvfe_id is left 0 and
 * back-filled by dump_uverbsfile() once file collection assigns it.
 */
static int rdma_capture_pid_uverbs(pid_t pid)
{
	char path[64];
	DIR *d;
	struct dirent *de;
	int pidfd = -1, ret = -1;

	snprintf(path, sizeof(path), "/proc/%d/fd", pid);
	d = opendir(path);
	if (!d) {
		pr_perror("rdma capture: opendir %s", path);
		return -1;
	}

	while ((de = readdir(d))) {
		char link[PATH_MAX];
		ssize_t n;
		struct stat st;
		UverbsFileEntry uve = UVERBS_FILE_ENTRY__INIT;
		char ibdev[64];
		uint32_t driver_id;
		int criu_driver = 0, fd_no, uctx_fd;

		if (de->d_name[0] == '.')
			continue;

		n = readlinkat(dirfd(d), de->d_name, link, sizeof(link) - 1);
		if (n < 0)
			continue;
		link[n] = '\0';
		if (strncmp(link, "/dev/infiniband/uverbs", strlen("/dev/infiniband/uverbs")) != 0)
			continue;

		if (fstatat(dirfd(d), de->d_name, &st, 0) < 0 || !S_ISCHR(st.st_mode))
			continue;

		fd_no = atoi(de->d_name);

		if (parse_fdinfo_pid(pid, fd_no, FD_TYPES__UVERBSFD, &uve)) {
			pr_err("rdma capture: parse fdinfo for pid=%d fd=%d (%s) failed\n", pid, fd_no, link);
			goto out;
		}

		if (rdma_resolve_cdev_identity(major(st.st_rdev), minor(st.st_rdev), ibdev, sizeof(ibdev),
					       &driver_id, &criu_driver))
			goto out;

		if (rdma_ufile_already_captured(pid, ibdev, uve.has_ctxn, uve.ctxn))
			continue;

		if (!kdat.has_pidfd_getfd) {
			pr_err("rdma capture: pidfd_getfd is required to dup the dumpee's uverbs context "
			       "(pid=%d %s) but the kernel does not support it\n",
			       pid, link);
			goto out;
		}

		if (pidfd < 0) {
			pidfd = syscall(__NR_pidfd_open, pid, 0);
			if (pidfd < 0) {
				pr_perror("rdma capture: pidfd_open(%d)", pid);
				goto out;
			}
		}

		uctx_fd = syscall(__NR_pidfd_getfd, pidfd, fd_no, 0);
		if (uctx_fd < 0) {
			pr_perror("rdma capture: pidfd_getfd(pid=%d fd=%d %s)", pid, fd_no, link);
			goto out;
		}

		if (rdma_refuse_unrestorable_uobjs(uctx_fd, driver_id, pid, ibdev, uve.has_ctxn ? uve.ctxn : 0)) {
			close(uctx_fd);
			goto out;
		}

		/* uvfe_id deferred: dump_uverbsfile() back-fills it. */
		if (rdma_note_dumped_ufile(0, uve.has_ctxn, uve.ctxn, criu_driver, driver_id, pid, ibdev,
					   uctx_fd, fd_no))
			goto out;

		pr_info("rdma capture: pid=%d ibdev=%s ctxn=%u (fd=%d) captured for uobj DAG\n", pid, ibdev,
			uve.has_ctxn ? uve.ctxn : 0, fd_no);
	}

	ret = 0;
out:
	if (pidfd >= 0)
		close(pidfd);
	closedir(d);
	return ret;
}

/*
 * Early uverbs-context capture pass (see rdma.h). Runs after the RDMA
 * coverage/exclusivity checks and *before* the datapath freeze
 * (checkpoint_devices) and the memory snapshot: it records the tree's
 * uverbs contexts and drives the order-sensitive half of the uobject DAG
 * (rdma_capture_uobj_dag) while the device is still live, so the QP
 * enumeration's firmware QUERY_QP and the per-QP cap query hit a live
 * command ring rather than a suspended VF.
 */
int rdma_capture_uverbs_contexts(struct pstree_item *root)
{
	struct pstree_item *item;

	if (!root)
		return 0;

	/*
	 * dmabuf_fds is appended to, one line per exported MR, so a file left
	 * in the image directory by an earlier dump would put its stale fd
	 * numbers ahead of ours -- and the cuda plugin hands the file to
	 * cuda-checkpoint whenever it exists, even if this dump exports
	 * nothing. Start every dump without one.
	 */
	if (unlinkat(get_service_fd(IMG_FD_OFF), "dmabuf_fds", 0) && errno != ENOENT) {
		pr_perror("rdma capture: remove stale dmabuf_fds");
		return -1;
	}

	for_each_pstree_item(item) {
		if (!item->pid || item->pid->real <= 0)
			continue;
		if (rdma_capture_pid_uverbs(item->pid->real))
			return -1;
	}

	/* No uverbs contexts in the tree -> nothing to capture. */
	if (list_empty(&rdma_dumped_ufiles))
		return 0;

	return rdma_capture_uobj_dag();
}

static int dump_uverbsfile(int lfd, u32 id, const struct fd_parms *p)
{
	UverbsFileEntry uve = UVERBS_FILE_ENTRY__INIT;
	FileEntry fe = FILE_ENTRY__INIT;
	const struct rdma_dumped_ufile *uf;
	struct cr_img *img;
	const char *claimer = NULL;
	char ibdev[64];
	char driver[64];
	int rcd;
	int ret = -1;

	uve.id = id;

	if (parse_fdinfo_pid(p->pid, p->fd, FD_TYPES__UVERBSFD, &uve))
		return -1;

	if (dump_one_reg_file(lfd, id, p))
		return -1;

	/*
	 * Resolve the cdev to its ibdev and backing kernel driver. Both go
	 * into the image so restore can pick the right RDMA_DRIVER_* without
	 * inferring it (and so future per-provider plugins can claim the
	 * context by driver name).
	 */
	if (rdma_ibdev_from_chrdev(major(p->stat.st_rdev),
				   minor(p->stat.st_rdev),
				   ibdev, sizeof(ibdev))) {
		pr_err("Can't resolve ibdev for uverbs cdev %u:%u\n",
		       major(p->stat.st_rdev), minor(p->stat.st_rdev));
		goto out;
	}
	if (rdma_driver_name_from_ibdev(ibdev, driver, sizeof(driver))) {
		pr_err("Can't resolve kernel driver for ibdev '%s'\n", ibdev);
		goto out;
	}

	uve.ib_dev = xstrdup(ibdev);
	uve.driver_name = xstrdup(driver);
	if (!uve.ib_dev || !uve.driver_name)
		goto out;

	uve.driver_id = rdma_driver_name_to_id(driver);
	uve.has_driver_id = true;
	if (uve.driver_id == RDMA_DRIVER_UNKNOWN) {
		pr_err("Unknown RDMA driver '%s' for ibdev '%s' (uverbs cdev %u:%u). "
		       "Add a mapping to rdma_driver_name_to_id() in criu/rdma/driver.c.\n",
		       driver, ibdev,
		       major(p->stat.st_rdev), minor(p->stat.st_rdev));
		goto out;
	}

	/*
	 * Stamp which CRIU plugin owns this context. The pre-suspend
	 * coverage check already ran the same arbitration whole-tree and
	 * passed, so this is expected to succeed; re-running it here binds
	 * the winning plugin's RdmaCriuDriver into the per-context image so
	 * restore can dispatch the cdev open by criu_driver without
	 * re-deriving it. Fail loudly on the (racy) miss rather than write
	 * an image no plugin could restore.
	 */
	rcd = rdma_arbitrate_plugin_claim(ibdev, uve.driver_id, &claimer);
	if (rcd < 0) {
		pr_err("Plugin arbitration failed for ibdev=%s driver=%s: %d\n", ibdev, driver, rcd);
		goto out;
	}
	if (rcd == RDMA_CRIU_DRIVER__RCD_UNKNOWN) {
		pr_err("No RDMA CRIU plugin claims ibdev=%s driver=%s (RDMA_DRIVER id=%u). Refusing to checkpoint a "
		       "context that no plugin can restore.\n",
		       ibdev, driver, uve.driver_id);
		goto out;
	}
	uve.criu_driver = rcd;
	uve.has_criu_driver = true;

	pr_info("Dumping uverbs char device %d with id %#x ibdev=%s driver=%s id=%u claimed by plugin '%s'", lfd, id,
		ibdev, driver, uve.driver_id, claimer);
	if (uve.has_ctxn)
		pr_info(" ctxn %u", uve.ctxn);
	pr_info("\n");

	/*
	 * Let the claiming plugin capture any per-ucontext driver-private
	 * state it needs to restore this context on the destination (mlx5:
	 * the UAR / bfreg snapshot its restore-mode GET_CONTEXT replays).
	 * Optional -- a no-op for plugins that register no such hook. lfd
	 * is the parasite-drained cdev fd, sharing the dumpee's ucontext
	 * IDR, so the plugin can QUERY_UCONTEXT against it.
	 */
	if (rdma_dispatch_dump_uverbs_context(rcd, ibdev, uve.driver_id, uve.ctxn, lfd, p->pid) < 0) {
		pr_err("Per-ucontext dump capture failed for ibdev=%s ctxn=%u\n", ibdev, uve.ctxn);
		ret = -1;
		goto out;
	}

	/*
	 * Back-fill this context's image id onto the record the early
	 * capture pass (rdma_capture_uverbs_contexts) already made before
	 * the datapath freeze. The uobject DAG walk ran there, on the live
	 * device, using a pidfd_getfd dup of this same ucontext; the emit
	 * phase reads uvfe_id back off the record to stamp each entry's
	 * ufile_id. A context with no capture record is a dump bug -- fail
	 * closed.
	 *
	 * Must precede the pb_write_one() below: the record also holds the
	 * holder fd number and the default async file's ID, which go into
	 * the same entry.
	 */
	ret = rdma_bind_dumped_ufile_id(p->pid, ibdev, uve.has_ctxn, uve.ctxn, uve.id, &uf);
	if (ret)
		goto out;
	uve.default_async_file_id = uf->default_async_file_id;
	uve.has_default_async_file_id = true;
	if (uf->holder_fd_no >= 0) {
		/*
		 * Where the restored task will hold this cdev: its pid is
		 * preserved by criu and setup_and_serve_out() reinstalls the
		 * fd at its original number, so the pair still addresses this
		 * context once the task is running. The dma-buf MR bind pass
		 * needs that, criu's own fd on the context being long gone by
		 * then.
		 */
		uve.holder_pid = p->pid;
		uve.has_holder_pid = true;
		uve.holder_fd = uf->holder_fd_no;
		uve.has_holder_fd = true;
	}

	fe.type = FD_TYPES__UVERBSFD;
	fe.id = uve.id;
	fe.uvfd = &uve;

	img = img_from_set(glob_imgset, CR_FD_FILES);
	ret = pb_write_one(img, &fe, PB_FILE);
	if (ret)
		goto out;
out:
	xfree(uve.ib_dev);
	xfree(uve.driver_name);
	return ret;
}

const struct fdtype_ops uverbs_dump_ops = {
	.type = FD_TYPES__UVERBSFD,
	.dump = dump_uverbsfile,
};

/*
 * Restore-time counterpart of dump_uverbsfile()'s arbitration step.
 *
 * Re-run the per-plugin claim() probe against the restoring host's
 * loaded plugin set and confirm the plugin that would claim this ibdev
 * right now matches the one recorded in the image. Catches operator
 * misconfiguration before the cdev is opened:
 *
 *   (a) image carries criu_driver=RCD_X but the destination has no
 *       plugin returning RCD_X for this ibdev (e.g. the matching
 *       plugin .so was never installed on the destination);
 *   (b) the destination has a *different* plugin claiming this ibdev
 *       than the source did -- refuse to silently swap plugins;
 *   (c) the plugin is present but declines (a host-side gate the
 *       source had is missing on the destination).
 *
 * Abort here rather than let the open dispatcher hand the cdev to a
 * plugin the image was not dumped against.
 */
static int uverbsfd_validate_claim(const UverbsFileEntry *uvfe)
{
	const char *claimer = NULL;
	int rcd;

	if (!uvfe->has_criu_driver) {
		pr_err("uverbsfd id %#x has no criu_driver in image; image predates plugin-claim arbitration. "
		       "Re-dump with current criu.\n",
		       uvfe->id);
		return -1;
	}

	rcd = rdma_arbitrate_plugin_claim(uvfe->ib_dev ?: "?", uvfe->driver_id, &claimer);
	if (rcd < 0) {
		pr_err("uverbsfd id %#x: arbitration failed at restore: %d\n", uvfe->id, rcd);
		return -1;
	}
	if (rcd == RDMA_CRIU_DRIVER__RCD_UNKNOWN) {
		pr_err("uverbsfd id %#x: no RDMA plugin on this host claims ibdev=%s driver=%s. Image was dumped with "
		       "criu_driver=%d; install the matching plugin before restoring.\n",
		       uvfe->id, uvfe->ib_dev ?: "?", uvfe->driver_name ?: "?", (int)uvfe->criu_driver);
		return -1;
	}
	if ((int)uvfe->criu_driver != rcd) {
		pr_err("uverbsfd id %#x: image was dumped under criu_driver=%d but plugin '%s' (rcd=%d) claims "
		       "ibdev=%s on this host. Refusing to silently swap plugins between dump and restore.\n",
		       uvfe->id, (int)uvfe->criu_driver, claimer, rcd, uvfe->ib_dev ?: "?");
		return -1;
	}

	pr_info("uverbsfd id %#x: restore claim OK (plugin '%s' rcd=%d ibdev=%s)\n", uvfe->id, claimer, rcd,
		uvfe->ib_dev ?: "?");
	return 0;
}

static int uverbsfd_open(struct file_desc *d, int *new_fd)
{
	struct uverbsfd_file_info *ui;
	int fd;

	ui = container_of(d, struct uverbsfd_file_info, d);

	/*
	 * driver_id is mandatory in the image as of the rxe-hardcoding
	 * removal. Older images without the field cannot be restored
	 * (we explicitly chose not to carry backwards compatibility for
	 * the in-flight rdma path).
	 */
	if (!ui->uvfe->has_driver_id) {
		pr_err("uverbsfd id %#x has no driver_id; image too old or "
		       "produced by criu without RDMA driver detection. "
		       "Re-dump with current criu.\n",
		       ui->uvfe->id);
		return -1;
	}

	/*
	 * Confirm a plugin on this host claims the context and matches the
	 * one the image was dumped under before we touch the kernel.
	 */
	if (uverbsfd_validate_claim(ui->uvfe))
		return -1;

	pr_info("Opening uverbsfd id %#x ibdev=%s driver=%s(%u) ctxn %u\n",
		ui->uvfe->id,
		ui->uvfe->ib_dev ?: "?",
		ui->uvfe->driver_name ?: "?",
		ui->uvfe->driver_id,
		ui->uvfe->has_ctxn ? ui->uvfe->ctxn : 0);

	/*
	 * Resolve and open the destination cdev via the claiming plugin
	 * rather than open_reg_by_id(). The image's reg_file_entry carries
	 * the source's cdev path, but the same ibdev may live at a
	 * different minor on the destination (cross-host move, reboot probe
	 * order, rdma link churn). The plugin maps ibdev -> current cdev
	 * and hands back an fd that already has a kernel ucontext on it, so
	 * uverbsfd_open() does not issue GET_CONTEXT itself (the kernel
	 * rejects two GET_CONTEXTs on one struct file). The source-recorded
	 * reg_file_entry stays in the image as a `crit decode` diagnostic
	 * but nothing on restore opens it.
	 */
	fd = rdma_dispatch_open_uverbs_cdev(ui->uvfe);
	if (fd < 0)
		return -1;

	if (uverbs_alloc_event_files(ui, fd)) {
		close(fd);
		return -1;
	}

	/*
	 * R3 per-uobject restore. The plugin handed back a cdev with a
	 * restore-mode ucontext on it; replay every uobject the dump
	 * captured under this ufile by issuing the matching RESTORE_<TYPE>
	 * verb. PD only for now (the verb itself lands next); no-op when
	 * the dump produced no rdma_uobj.img coverage for this ufile_id,
	 * which matches the pre-R3 bare-context baseline.
	 *
	 * driver_id is the kernel's RDMA_DRIVER_* enum (what the
	 * UVERBS_OBJECT_RESTORE ioctl header matches), distinct from the
	 * per-plugin RdmaCriuDriver the DAG group caches as hw_driver_id.
	 */
	if (rdma_restore_uobj_dag_for_ufile(fd, ui->uvfe->id, ui->uvfe->driver_id)) {
		close(fd);
		return -1;
	}

	ui->opened = true;

	*new_fd = fd;
	return 0;
}

static struct file_desc_ops uverbs_desc_ops = {
	.type = FD_TYPES__UVERBSFD,
	.open = uverbsfd_open,
};

static int collect_one_uverbsfd(void *o, ProtobufCMessage *base, struct cr_img *i)
{
	struct uverbsfd_file_info *ui = o;

	ui->uvfe = pb_msg(base, UverbsFileEntry);
	file_desc_add(&ui->d, ui->uvfe->id, &uverbs_desc_ops);

	{
		struct uverbs_collected_ufile *cu = xzalloc(sizeof(*cu));

		if (!cu)
			return -1;
		cu->ui = ui;
		list_add_tail(&cu->link, &uverbs_collected_ufiles);
	}

	pr_info("Collected uverbsfd ctxn %d\n", ui->uvfe->ctxn);

	return 0;
}

struct collect_image_info uverbsfd_cinfo = {
	.fd_type = CR_FD_UVERBS_FILE,
	.pb_type = PB_UVERBS_FILE,
	.priv_size = sizeof(struct uverbsfd_file_info),
	.collect = collect_one_uverbsfd,
};

/* ---------------- late DMA-BUF MR bind pass ---------------- */

struct dmabuf_bind_ctx {
	int cmd_fd;
	uint32_t driver_id;
	const int *fds;
	unsigned int n_fds;
	unsigned int n_bound;
	const char *ibdev;
};

/*
 * UAPI lag shim, as in uobj_dump.c: UVERBS_METHOD_MR_BIND_DMABUF is the 9th
 * entry of enum uverbs_methods_mr, its attributes the 1st and 2nd of enum
 * uverbs_attrs_mr_bind_dmabuf_ids. Numeric copies so criu builds against
 * kernel headers that predate the verb.
 */
#ifndef UVERBS_METHOD_MR_BIND_DMABUF
#define UVERBS_METHOD_MR_BIND_DMABUF 8
#endif
#ifndef UVERBS_ATTR_MR_BIND_DMABUF_HANDLE
#define UVERBS_ATTR_MR_BIND_DMABUF_HANDLE 0
#endif
#ifndef UVERBS_ATTR_MR_BIND_DMABUF_FD
#define UVERBS_ATTR_MR_BIND_DMABUF_FD 1
#endif

/*
 * Point unbound MR @handle at @dmabuf_fd, keeping the key. Core uverb,
 * the restore half of the UNBIND_DMABUF issued at dump; -EINVAL if the
 * MR is not in the unbound state, -EOPNOTSUPP if the driver lacks it.
 */
int rdma_send_bind_dmabuf_mr(int cmd_fd, uint32_t driver_id, uint32_t handle, int dmabuf_fd)
{
	struct {
		struct ib_uverbs_ioctl_hdr hdr;
		struct ib_uverbs_attr attrs[2];
	} cmd = {};

	cmd.hdr.length = sizeof(cmd.hdr) + 2 * sizeof(cmd.attrs[0]);
	cmd.hdr.object_id = UVERBS_OBJECT_MR;
	cmd.hdr.method_id = UVERBS_METHOD_MR_BIND_DMABUF;
	cmd.hdr.num_attrs = 2;
	cmd.hdr.driver_id = driver_id;

	cmd.attrs[0].attr_id = UVERBS_ATTR_MR_BIND_DMABUF_HANDLE;
	cmd.attrs[0].len = 0;
	cmd.attrs[0].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[0].data = handle;

	/* RAW_FD wire form: len == 0, the fd in .data as a signed 64-bit. */
	cmd.attrs[1].attr_id = UVERBS_ATTR_MR_BIND_DMABUF_FD;
	cmd.attrs[1].len = 0;
	cmd.attrs[1].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[1].data = (uint64_t)(int64_t)dmabuf_fd;

	if (ioctl(cmd_fd, RDMA_VERBS_IOCTL, &cmd))
		return -errno;
	return 0;
}

static int dmabuf_bind_one_mr(uint32_t ufile_handle, uint32_t lkey, uint32_t dmabuf_index, void *arg)
{
	struct dmabuf_bind_ctx *c = arg;
	int ret;

	if (dmabuf_index >= c->n_fds) {
		pr_err("rdma dmabuf bind: MR handle=%u on ibdev=%s wants dmabuf_fds line %u but the file has %u\n",
		       ufile_handle, c->ibdev, dmabuf_index, c->n_fds);
		return -1;
	}

	ret = rdma_send_bind_dmabuf_mr(c->cmd_fd, c->driver_id, ufile_handle, c->fds[dmabuf_index]);
	if (ret) {
		pr_err("rdma dmabuf bind: BIND_DMABUF handle=%u lkey=%#x fd=%d on ibdev=%s failed: %d (%s)\n",
		       ufile_handle, lkey, c->fds[dmabuf_index], c->ibdev, ret, strerror(-ret));
		return -1;
	}

	pr_info("rdma dmabuf bind: MR handle=%u lkey=%#x on ibdev=%s bound to dmabuf_fds[%u]=%d\n", ufile_handle,
		lkey, c->ibdev, dmabuf_index, c->fds[dmabuf_index]);
	c->n_bound++;
	return 0;
}

/*
 * Read dmabuf_fds into @fds. Returns the count, 0 if the file is absent
 * (a checkpoint with no DMA-BUF-backed MRs), -1 on error.
 */
static int dmabuf_fds_read(int *fds, unsigned int max)
{
	char buf[32];
	unsigned int n = 0;
	FILE *f;
	int img_fd;

	img_fd = openat(get_service_fd(IMG_FD_OFF), "dmabuf_fds", O_RDONLY | O_CLOEXEC);
	if (img_fd < 0)
		return errno == ENOENT ? 0 : -1;

	f = fdopen(img_fd, "r");
	if (!f) {
		close(img_fd);
		return -1;
	}

	while (fgets(buf, sizeof(buf), f)) {
		char *end = NULL;
		long v;

		if (buf[0] == '\n')
			continue;
		if (n >= max) {
			pr_err("rdma dmabuf bind: dmabuf_fds has more than %u lines\n", max);
			fclose(f);
			return -1;
		}
		errno = 0;
		v = strtol(buf, &end, 10);
		if (errno || v < 0 || (*end != '\n' && *end != '\0')) {
			pr_err("rdma dmabuf bind: malformed dmabuf_fds line %u\n", n);
			fclose(f);
			return -1;
		}
		fds[n++] = (int)v;
	}

	fclose(f);
	return (int)n;
}

#define DMABUF_MAX_FDS 256

/*
 * Point every restored DMA-BUF-backed MR back at its buffer.
 *
 * Runs after RESUME_DEVICES_LATE, which is the earliest the buffers exist:
 * the plugin that owns them (a GPU plugin, say) recreates them there, and
 * rewrites dmabuf_fds in place with the fds they came back as. Until then
 * each such MR is an identity with nothing behind it, RESTORE_MR having
 * adopted its mkey unbacked.
 *
 * criu's own fd on the ucontext is long gone by now -- it was dup2'd into
 * the task and closed -- so the cdev is fetched back out of the restored
 * task with pidfd_getfd, using the pid and fd number recorded at dump. Both
 * survive: criu restores a task under its original pid and reinstalls each
 * fd at its original number.
 */
int rdma_bind_dmabuf_mrs_late(void)
{
	struct uverbs_collected_ufile *cu;
	int fds[DMABUF_MAX_FDS];
	unsigned int total_bound = 0;
	int n_fds, ret = 0;

	n_fds = dmabuf_fds_read(fds, DMABUF_MAX_FDS);
	if (n_fds < 0)
		return -1;
	if (n_fds == 0)
		return 0;

	list_for_each_entry(cu, &uverbs_collected_ufiles, link) {
		UverbsFileEntry *uvfe = cu->ui->uvfe;
		struct dmabuf_bind_ctx c = {};
		int pidfd, cmd_fd;

		if (!uvfe->has_holder_pid || !uvfe->has_holder_fd)
			continue;

		pidfd = syscall(__NR_pidfd_open, uvfe->holder_pid, 0);
		if (pidfd < 0) {
			pr_perror("rdma dmabuf bind: pidfd_open(%u)", uvfe->holder_pid);
			return -1;
		}
		cmd_fd = syscall(__NR_pidfd_getfd, pidfd, uvfe->holder_fd, 0);
		close(pidfd);
		if (cmd_fd < 0) {
			pr_perror("rdma dmabuf bind: pidfd_getfd(pid=%u fd=%u)", uvfe->holder_pid,
				  uvfe->holder_fd);
			return -1;
		}

		c.cmd_fd = cmd_fd;
		c.driver_id = uvfe->driver_id;
		c.fds = fds;
		c.n_fds = (unsigned int)n_fds;
		c.ibdev = uvfe->ib_dev ?: "?";

		ret = rdma_uobj_foreach_dmabuf_mr(uvfe->id, dmabuf_bind_one_mr, &c);
		close(cmd_fd);
		if (ret)
			return -1;

		total_bound += c.n_bound;
	}

	/*
	 * Every line is a buffer some MR asked for. A shortfall means the
	 * image and the walk disagree about which MRs are dma-buf backed,
	 * which would otherwise surface as an MR that silently never gets
	 * its memory back.
	 */
	if (total_bound != (unsigned int)n_fds) {
		pr_err("rdma dmabuf bind: bound %u MR(s) but dmabuf_fds has %d line(s)\n", total_bound, n_fds);
		return -1;
	}

	pr_info("rdma dmabuf bind: %u DMA-BUF MR(s) rebound\n", total_bound);
	return 0;
}

/*
 * Let every ibdev the restore collected a uverbs file for come back
 * online, once each, after rdma_bind_dmabuf_mrs_late() has pointed the
 * restored MRs at real memory.
 *
 * Its own pass rather than something hung off the bind loop: that loop
 * returns early when the image carries no dma-buf fds at all, and an
 * ibdev with no DMA-BUF-backed MRs still has to be resumed.
 *
 * A failure is reported but neither stops the walk nor fails the restore.
 * The process is already restored by this point; tearing it down over a
 * late coordination failure would be worse than surfacing it.
 */
int rdma_resume_collected_ibdevs(void)
{
	struct uverbs_collected_ufile *cu, *prev;
	int resumed = 0, failed = 0, ret;

	list_for_each_entry(cu, &uverbs_collected_ufiles, link) {
		UverbsFileEntry *uvfe = cu->ui->uvfe;
		const char *ibdev = uvfe->ib_dev ?: "?";
		bool seen = false;

		if (!uvfe->has_criu_driver)
			continue;

		/* One ibdev, many contexts: resume it once. */
		list_for_each_entry(prev, &uverbs_collected_ufiles, link) {
			UverbsFileEntry *pe = prev->ui->uvfe;

			if (prev == cu)
				break;
			if (pe->has_criu_driver && pe->criu_driver == uvfe->criu_driver &&
			    !strcmp(pe->ib_dev ?: "?", ibdev)) {
				seen = true;
				break;
			}
		}
		if (seen)
			continue;

		ret = rdma_dispatch_resume_ibdev(uvfe);
		if (ret == -ENOTSUP)
			continue;
		if (ret < 0) {
			pr_err("rdma: resume of ibdev=%s (criu_driver=%u) failed: %d\n", ibdev,
			       uvfe->criu_driver, ret);
			failed++;
			continue;
		}
		resumed++;
	}

	if (resumed || failed)
		pr_info("rdma: resumed %d ibdev(s) after the DMA-BUF bind pass, %d failed\n", resumed, failed);
	return 0;
}
