# Completion channels and async event files: CRIU design

CRIU-side design for checkpointing a process that uses completion
channels (`ibv_create_comp_channel`, `ibv_req_notify_cq`,
`ibv_get_cq_event`) and async event files (`ibv_get_async_event`) on
mlx5 vfmig. It follows the kernel agent's design "Completion channels
and async event files across a migration" (the kernel design below),
which defines the kernel ABI: fdinfo identity, `UVERBS_OBJECT_CHECKPOINT`
queries, the new RESTORE_CQ / RESTORE_QP inputs, async event peek and
re-queue, and the mlx5 replay of early completion EQEs.

Trees: kernel `criu-rdma-7.2-ofed-devel` at 6078fc06d511 (phase 1
landed by 86a952fd0504; phase 2 by ef0de188b5b6 and 4d7b132449dc; the
RNR-held send state in VFMIG_QUERY_QP by 887fe97ceea8), CRIU
`criu-rdma-7.2-ofed-devel` at 2d1932f93.

Every stage below is implemented. Scope is mlx5 vfmig. rxe takes the
core changes (S1's ioctl GET_CONTEXT and default async file, S4's
refusals, P1's event file binding) but refuses a CQ on a completion
channel at dump: rxe's RESTORE_CQ does not carry the CQ's arm state
(`cq->notify`), so a restored armed CQ would never fire.

## Stages

| stage | needs kernel | content |
|-------|--------------|---------|
| S1 | no | restore context opened with the ioctl GET_CONTEXT; the image's default async file allocated first |
| S2 | no | contexts keyed by (ibdev, ctxn); every restore context of a VF open before any closes |
| S3 | no | image schema for event files and per-object event fields |
| S4 | no | dump refuses XRC domains, WQs and RWQ indirection tables |
| P1 | phase 1 | fill and use the schema: classify event files, bind channels and async files at restore, seed counters, carry queued completion events |
| P2 | phase 2 | carry queued async events (peek and re-queue) |

S1 to S4 did not need the kernel phase 1. Each is useful on its own:
S1 fixes event delivery for restored objects, and S2 fixes
multi-device processes.

## How the code fitted before these stages

### Dump

`cr-dump.c` runs, in order:

1. `rdma_check_dump_coverage()`, right after `collect_pstree()`.
2. `rdma_capture_uverbs_contexts()`: for each task, acquire every uverbs
   cdev with `pidfd_getfd`, and walk its uobjects through NLDEV plus
   the plugin's QUERY_CQ / QUERY_QP / QUERY_PD / QUERY_MR on the live
   command ring (`rdma_capture_uobj_dag()`).
   `dump_uverbsfile_cc_precheck()` refuses any context with a live
   completion channel (`INFO_HANDLES` counts FD objects correctly, even
   though every handle reads 0).
3. `rdma_suspend_captured_ibdevs()`: suspend each ibdev once and record
   it for rollback.
4. `dump_one_task()` per task: FDs are dumped here. Every
   `[infinibandevent]` FD is dumped as `FD_TYPES__UVERBSASYNCFD`, with
   only `ctxn` from fdinfo.
5. `rdma_emit_uobj_dag()`: write `rdma_uobj.img`.

### Restore

- `uverbsfd_open()` (core, `criu/rdma/uverbsfd.c`) asks the claiming
  plugin for a cdev FD (`rdma_dispatch_open_uverbs_cdev()`). The vfmig
  plugin opens the context lazily on first use
  (`vfmig_ensure_cdev_open()`): write-path GET_CONTEXT with
  VFMIG_RESTORE, RESTORE_UCONTEXT or RESTORE_DYN_UARS, a re-query, then
  parks its FD above `VFMIG_CACHED_FD_FLOOR` until `fini` and hands
  core a dup.
- `uverbsfd_open()` then queues the uobject DAG
  (`rdma_restore_uobj_dag_for_ufile()`). For mlx5, RESTORE_CQ and
  RESTORE_QP are deferred to the PIE: `uobj_prepare_cq()` and
  `uobj_prepare_qp()` keep a dup of the command FD, and
  `rdma_prepare_rdma_cqs()` / `_qps()` copy the requests into the
  restorer's arguments. The verbs run in the task, after its FDs are in
  place and its VMAs are laid out.
- Finally `uverbsfd_open()` records `ctxn_uverbsfd_id_map[ctxn]`.
  `uverbsasyncevfd_open()` waits until that is set, then issues
  `ASYNC_EVENT_ALLOC` on the context's command FD.

Three consequences matter here:

- **The default async file is wrong today.** The write-path GET_CONTEXT
  creates an async file, which becomes the context's default, and
  `vfmig_send_get_context_v2()` closes its FD. CRIU's later
  `ASYNC_EVENT_ALLOC` file is not the default. Restored CQs and QPs are
  restored without `EVENT_FD`, so their async events go to the hidden
  default, which nobody can read.
- **Event FDs reach RESTORE_CQ and RESTORE_QP in the PIE.** `EVENT_FD`
  and `COMP_CHANNEL` are FD numbers that have to be valid in the task
  when the PIE issues the verb. They get passed the same way as the
  command FD: a dup made in the task during file restore, carried in
  the restorer's arguments.
- **Contexts are keyed by ctxn alone.** `ctxn` is the context's
  restrack ID, which is per ibdev, so two contexts on different devices
  can share one. Core's `ctxn_uverbsfd_id_map[ctxn]`, the async FD's
  `ctxn` lookup, and the plugin's `source_ctxn` match in
  `rdma_mlx5_vfmig_plugin_open_uverbs_cdev()` all collide when a
  process has contexts on two VFs.

## S1: ioctl GET_CONTEXT and the default async file

### Plugin

`vfmig_send_get_context_v2()` issues `UVERBS_METHOD_GET_CONTEXT` on
`UVERBS_OBJECT_DEVICE`:

- `UVERBS_ATTR_UHW_IN`: the same `mlx5_ib_alloc_ucontext_req_v2_local`
  as today, flags included (VFMIG_RESTORE, VFMIG_ADOPT_TD with `tdn` /
  `td_uid`).
- `UVERBS_ATTR_UHW_OUT`: `mlx5_ib_alloc_ucontext_resp_local`.
- No core attributes. `NUM_COMP_VECTORS`, `CORE_SUPPORT` and `FD_ARR`
  are all `UA_OPTIONAL` (`uverbs_std_types_device.c:511-521`), and the
  plugin uses none of them.

The function no longer receives or closes an `async_fd`. Its error
codes stay the same, so `vfmig_get_restore_context()`'s ADOPT_TD
fallback on `-EOPNOTSUPP` and `vfmig_explain_get_context_einval()` are
unchanged. The kernel design confirms mlx5's `alloc_ucontext` reads
only `udata`, so both paths look the same to it.

The rxe plugin's `rxe_send_get_context_restore()` switches the same
way: ioctl GET_CONTEXT with `driver_id = RDMA_DRIVER_RXE` and the
restore-mode `rxe_alloc_ucontext_req` as `UHW_IN`.

The capture walk records each CQ's `user_handle` from core
`CHECKPOINT_QUERY_EVENTS`, for every driver, and both RESTORE_CQ paths
pass it: the master-side one rxe uses and the PIE one mlx5 uses. An
image without it is refused at restore. The same query refuses, before
the suspend, a CQ or QP with no async event file (`async_file_id` 0):
the kernel now fails RESTORE_CQ and RESTORE_QP without `EVENT_FD` when
the context has no default async file.

### Core

`uverbsfd_open()` allocates the context's default async file itself,
right after the plugin returns the cdev FD and before it marks the
context open, so no other `ASYNC_EVENT_ALLOC` can come first:

1. Find the image's default async file for this context: the
   `uverbs_event_file_entry` with this context's (`ib_dev`, `ctxn`)
   and `is_default` set (S3).
2. `ASYNC_EVENT_ALLOC` on the command FD, and keep the FD on that
   entry's file info, moved above the lowest service FD so it cannot
   collide with a target FD the file engine places later.
3. When the file engine later opens that entry,
   `uverbsasyncevfd_open()` hands back the FD it already has instead of
   allocating another. It waits for the context to be opened first.

The entry's owner must be the process that opens the context; an image
where another task owns it is refused, since the FD would be in the
wrong process.

Before P1 filled `is_default`, an image had no way to say which async
file is the default, and S1 used the rule that holds for every
rdma-core process (see "Assumptions"): a context with exactly one async
file treats it as the default, and a context with more than one is
refused at dump, naming the files. A context with none restores with no
default async file; it can hold no CQ or QP, since those are refused at
dump.

P1 replaced that rule with the kernel's `default` flag, and catches an
object whose async file exists but has no FD in the dumped tree, such as
the hidden default of a context restored by an older CRIU.

### Effect

Restored CQs and QPs, restored without `EVENT_FD` until P1, fell back
to the async file the process reads. Their events carry the
source `user_handle`, so rdma-core's `ibv_get_async_event` and
`ibv_ack_async_event` find the right `struct ibv_cq` / `ibv_qp`. With
the old `user_handle = 0` on CQs, a CQ event would have reached the
process with a NULL CQ, which `ibv_ack_async_event` dereferences. Objects the process
creates after restore were already fine on rdma-core's ioctl paths,
which pass `EVENT_FD = context->async_fd`. Now they are also fine on
the write paths.

A restored process no longer carries a hidden default async file. That
matters for chained migration: after P1, a context whose default has no
FD is refused at dump (kernel design, "Event files with no FD").

## S2: context identity and the open-before-close rule

### Key contexts by (ibdev, ctxn)

- The early capture records (`rdma_ufile_already_captured`,
  `rdma_bind_dumped_ufile_id`) match on pid, ibdev and ctxn.
- The event file entry carries `ib_dev`, the source ibdev of its
  context, next to `ctxn`. It names the device rather than the
  context's `uverbs_file_entry.id` because the event FD can be dumped
  before its cdev, and the context's image id is only back-filled when
  the cdev is dumped.
- At restore, core finds the parent context among the collected
  `uverbs_file_entry`s by (ib_dev, ctxn), and retries until that
  context is open. `ctxn_uverbsfd_id_map` is gone.
- The plugin's open and resume hooks match restored contexts on
  (source ibdev, ctxn), not ctxn alone.

At dump, an event file's fdinfo names its device (`ibdev`, ask 1), and
the dump requires it. An earlier fallback that guessed the device from
the captured contexts with the same ctxn is gone.

### Open every restore context of a VF before closing any

mlx5 refuses further restore-mode contexts for a LOAD once one from it
has been destroyed (kernel `main.c` 2292-2303). On the success path
this already holds: the plugin parks every context it opens until
`fini`, which runs after all contexts are open. The failure paths in
`vfmig_ensure_cdev_open()` close a context that GET_CONTEXT created,
but the restore fails at that point anyway.

S2 makes the rule explicit rather than incidental, with comments on
`struct vfmig_restored_ctx` and at the park in
`vfmig_ensure_cdev_open()`.

`run_vfmig_multictx_cr.sh` `MODE=one_vf` exercises it with two contexts
on one VF. Every context on a VF maps the same cdev, so
`UPDATE_VMA_MAP` cannot tell their UAR VMAs apart by path. The dump
records each context's mappings from the `mmap:` lines of its cdev
fdinfo (kernel ask 2), one `mlx5_vfmig.img` record per context, with
the pid of the process it was dumped through. Restore routes each VMA
to the context whose mapping covers its address and offset. When
contexts of two processes mapped the same address, the restoring
task's context wins. A page no context lists, such as mlx5's clock
info page, goes to the task's context on the device. A dump of a VF
with two contexts on a kernel that prints no `mmap:` lines fails
before SAVE.

## S3: image schema

Old images are not supported, so messages change in place.

### Event files: `uverbsfd.proto`

`uverbs_async_ev_file_entry` becomes `uverbs_event_file_entry`, still
behind `FD_TYPES__UVERBSASYNCFD`. Both kinds share one FD type because
they share one anon inode name and one restore entry point; `kind`
selects between them.

```proto
enum uverbs_event_file_kind {
	UVEF_UNKNOWN		= 0;
	UVEF_ASYNC_EVENT	= 1;
	UVEF_COMP_CHANNEL	= 2;
};

message uverbs_queued_event {
	required uint64		element		= 1;	/* as read() returns it */
	required uint32		event_type	= 2;
	required uint32		obj_type	= 3;	/* UVERBS_OBJECT_CQ/QP; 0: device or port */
	optional uint32		obj_handle	= 4;	/* the object's ufile handle */
};

message uverbs_event_file_entry {
	required uint32			id		= 1;	/* CRIU file id */
	optional uint32			ctxn		= 2;
	optional string			ib_dev		= 3;	/* source ibdev of the context (S2) */
	optional uverbs_event_file_kind	kind		= 4;
	optional uint32			event_file_id	= 5;	/* kernel's per-context ID */
	optional bool			is_default	= 6;	/* async only */
	repeated uverbs_queued_event	queued		= 7;	/* P2, async only */
};
```

On `uverbs_file_entry`:

```proto
	optional uint32		default_async_file_id	= 9;	/* 0: no default */
```

### Per-object fields: `rdma_uobj.proto`

```proto
message rdma_cq_attrs {
	optional uint32		cqe_count		= 1;
	optional uint32		comp_vector		= 2;
	optional uint32		flags			= 3;
	optional uint64		user_handle		= 4;
	optional uint32		async_file_id		= 5;
	optional uint32		comp_channel_id		= 6;	/* 0: none */
	optional uint32		async_events_reported	= 7;
	optional uint32		comp_events_reported	= 8;
	optional uint32		comp_events_queued	= 9;
};

message rdma_qp_attrs {
	/* existing fields unchanged, user_handle = 40 included */
	optional uint32		async_file_id		= 41;
	optional uint32		async_events_reported	= 42;
};
```

`async_file_id`, `comp_channel_id` and `default_async_file_id` hold the
kernel's `event_file_id` values, scoped to the object's context. Restore
maps (context, `event_file_id`) to the restored FD, the context being
the `uverbs_file_entry` with the event file's (`ib_dev`, `ctxn`).

The CQ's `user_handle` is already in the image as of S1, filled from
the per-driver QUERY_CQ. P1 can take it from `CHECKPOINT_QUERY_EVENTS`
instead, or keep both and refuse a mismatch.

### Rules

- Restore refuses an image where two event files of one context share
  an `event_file_id` (the kernel design accepts wrap-around and leaves
  the check to restore).
- Restore refuses a CQ or QP whose `async_file_id`, or a CQ whose
  `comp_channel_id`, names no event file of its context.
- A field that is unset means its producer predates the stage that
  fills it. With old images out of scope, restore requires every P1
  field once P1 lands, as the IOVA work requires `iova_bits`.

## S4: dump refusals for XRC domains and WQs

The completion-channel precheck generalised to a table of object types
the restore cannot reproduce, each counted with `INFO_HANDLES` on the
context, before the suspend:

| object | refusal reason |
|--------|----------------|
| `UVERBS_OBJECT_XRCD` | no RESTORE_XRCD (SRQs were refused here until basic SRQs could be restored) |
| `UVERBS_OBJECT_WQ` | no RESTORE_WQ; raw packet QPs are not planned |
| `UVERBS_OBJECT_RWQ_IND_TBL` | only exists with WQs |

Differences from today's precheck:

- An `INFO_HANDLES` failure fails the dump instead of warning: the
  checks exist so the dump never gets past SAVE with a state restore
  cannot reproduce.
- The error names the object type, the count, the pid, the ibdev and
  the ctxn. Every type the context holds is named, not just the first.
- It runs in the early capture pass (`rdma_capture_pid_uverbs()`),
  right after the `pidfd_getfd` dup it needs for `INFO_HANDLES` and
  before the VF is suspended, so a refusal costs nothing.
  `rdma_check_dump_coverage()` only has netlink, which has no WQ or
  channel resources.
- A device without the object type (`INFO_HANDLES` returns `-ENOENT`)
  holds none of it.
- It covers every driver, so rxe also refuses XRC domains and WQs. An
  SRQ on rxe fails the dump in the SRQ walk, since the rxe plugin cannot
  dump SRQs.

Not in S4, but worth a follow-up: the walker only records PDs, MRs,
CQs and QPs, and silently omits any other live type, for example an
address handle used by UD sends. An allow-list check, refusing every
`UVERBS_OBJECT_*` type with live handles that core or the claiming
plugin does not restore, would turn those silent losses into refusals.
It needs a plugin hook for the driver-namespace types the plugin
restores itself (mlx5 dynamic UARs).

## P1: using the kernel's phase 1

### Dump

**Before the suspend,** the capture pass already runs
`CHECKPOINT_QUERY_EVENTS` per CQ and QP (S1's `user_handle` and
`async_file_id` check). The CQ and QP capture callbacks now copy the
file IDs and counters into the attrs the driver hook sees, which is
how rxe spots a channel-bound CQ.

**After the suspend,** in a new pass `rdma_capture_event_state()` that
runs right after `rdma_suspend_captured_ibdevs()`, on the cdev FDs the
capture pass already holds:

- `CHECKPOINT_QUERY_DEFAULT_ASYNC` per context: `default_async_file_id`.
- `CHECKPOINT_QUERY_EVENTS` per captured CQ and QP: `user_handle`, the
  file IDs, the counters and the queued counts, stored on the captured
  entries before `rdma_emit_uobj_dag()` writes them.

These are software-only, so they work on a suspended VF. They have to
run after the suspend because the queued counts keep changing until
then. Each CQ and QP logs its result (`uobj DAG: CQ handle=... events:
async_file_id=... comp_queued=...`).

**In `dump_one_task()`,** `dump_async_eventfile()` reads the new fdinfo
lines (`type`, `event_file_id`, `default`, `ibdev`) and fills `kind`,
`event_file_id`, `is_default` and `ib_dev`; each is required. It also
notes the file on its context's dump record. `events_queued` is only
logged; the kernel design calls it diagnostic.

**At emit,** before writing anything, a cross-check over everything
captured refuses the dump, reporting every case, when the context's
default async file, or the async file or channel a CQ or QP names, has
no FD in the dumped tree. The error names the file ID, the object, the
ibdev and the ctxn. A refusal at this point is after the suspend, so it
goes through the existing rollback of the held ibdevs, and the process
resumes with its queues intact (nothing was dequeued).

Two checks from the first draft live elsewhere. A CQ or QP with
`async_file_id` 0 is refused before the suspend (S1). An event file
held by a task other than the one opening its context is refused at
restore, where the file's owner is known.

The completion-channel row left S4's precheck table.

### Restore

1. `uverbsfd_open()`: plugin ioctl GET_CONTEXT (S1), then core creates
   every event file of the context, found by (`ib_dev`, `ctxn`) (S2):
   the default async file first (S1), then the other async files with
   `ASYNC_EVENT_ALLOC`, then the channels with the write command
   `IB_USER_VERBS_CMD_CREATE_COMP_CHANNEL` on the command FD. It holds
   each FD under (context, `event_file_id`), and the file engine later
   hands that FD back when it opens the entry. The image must name the
   default, each `event_file_id` once, and `is_default` on the default
   only.
3. `rdma_prepare_rdma_cqs()` / `_qps()`, in the task before the PIE:
   resolve each CQ's `async_file_id` and `comp_channel_id`, and each
   QP's `async_file_id`, to restored FDs, dup them as is done for the
   command FD, and put the dups and the counters in `struct rst_rdma_cq`
   / `rst_rdma_qp`.
4. PIE: RESTORE_CQ with `USER_HANDLE`, `EVENT_FD`,
   `COMP_EVENTS_REPORTED` and `ASYNC_EVENTS_REPORTED`, plus
   `COMP_CHANNEL` and `COMP_EVENTS_QUEUED` for a CQ on a channel;
   RESTORE_QP with `EVENT_FD` and `ASYNC_EVENTS_REPORTED`. Close the
   dups afterwards. rxe issues the same verbs master-side, with no dups.
5. RESUME_IBDEV lifts the RX fence, as today.

Every object passes `EVENT_FD` explicitly. The kernel's refusal of a
missing `EVENT_FD` before the default exists then only catches CRIU
bugs.

The order of channel and non-default async allocation does not matter
to the kernel. Only the default has to come first, and S1 guarantees
that.

`rdma_uobj.proto`'s comment that channels are rejected at dump is gone,
and the UAPI shims in `uobj_restore.c` and the PIE have the new
attribute IDs.

## P2: queued async events

- **Dump,** in `dump_async_eventfile()`: `CHECKPOINT_PEEK_EVENTS` per
  async file, retried with a larger buffer if the returned total is
  larger, into `uverbs_event_file_entry.queued`.
- **Restore,** in the PIE after every RESTORE_CQ and RESTORE_QP of the
  context: `RESTORE_EVENTS` per async file with entries. The kernel
  inserts them at the head of the queue, ahead of anything the
  destination raised meanwhile.

Device and port events are carried like the rest, as the kernel design
says.

## Assumptions to confirm on the test hosts

- **rdma-core opens contexts the way S1 assumes.** v39's
  `ibv_cmd_get_context()` should use the ioctl GET_CONTEXT, then
  `ASYNC_EVENT_ALLOC` for `context->async_fd`, so a process has exactly
  one async file and it is the default. Check with
  `strace -e ioctl,write` on `uverbs_ctx_holder`.
- **Nothing in CRIU relies on the write path's async FD.** Only
  `vfmig_send_get_context_v2()` closes it; core's
  `uverbsasyncevfd_open()` allocates its own.
- **The PIE can use FD dups made during file restore,** as it already
  does for the command FD. The event FD dups follow that path.

## Tests

No-hardware:

- `vfmig_image_test`: round-trip the new CQ and QP fields and an event
  file entry with queued events.

Hardware gates (`test/rdma`):

- **S1, default async file:** a holder with a QP; after restore, move
  the QP to error, and expect the event on the restored
  `context->async_fd` (today it goes to the hidden default). Then dump
  the restored process again.
- **S2** (`run_vfmig_multictx_cr.sh`; the holder's `HOLDER_EXTRA_CTX`
  opens extra contexts):
  - `MODE=two_vf`: contexts on two VFs with colliding ctxns (asserted),
    restored cross-slot. Each must reopen on its own destination cdev,
    have its async event file, and pass the holder's checks. The GUID
    check runs when the destination GUIDs differ. `SPLIT=1` (default)
    uses two processes, one VF each. `SPLIT=0` uses one process and
    needs the device name in event-file fdinfo.
  - `MODE=one_vf`: two contexts on one VF, in two processes
    (`SPLIT=1`) or one (`SPLIT=0`), restored cross-slot. Each restored
    context's fdinfo must list exactly the mappings it had on the
    source.
- **S4 refusals** (`run_vfmig_unrestorable_cr.sh`; the holder's
  `HOLDER_UNRESTORABLE=xrc|wq|rwq`): one holder per kind on one VF.
  The dump fails naming the type, before any suspend or SAVE, and the
  holder keeps working. A kind the VF cannot create is reported and
  skipped.
- **P1** (`run_vfmig_qp_traffic_cr.sh`):
  - `MODES=compch` (`qp_gid_holder comp-channel`): two CQs on one
    channel, one with an event taken and acked and armed again, the
    other with its event left unread, and an RTR QP whose COMM_EST was
    read. The dump must log the channel and the counters; after restore
    the unread event is the only one, and a new completion fires the
    armed CQ. One CQ cannot be both armed and holding an unread event:
    libmlx5 advances its arm sequence number only in
    `ibv_get_cq_event()`, and firmware ignores an arm with a stale one,
    leaving the CQ fired (`cqc.st` 0xa). The gate logs the armed CQ's
    `cqc.st` from debugfs before and after the traffic;
  - every restored holder must exit on SIGTERM, so `ibv_destroy_cq`
    and `ibv_destroy_qp` return on objects that had events before the
    dump;
  - `MODES=noasync` (`qp_gid_holder close-async`): the holder closes
    its default async FD; the dump fails with the file ID named, and
    the process keeps running;
  - not yet: chained dump, restore, dump again, restore again, with IDs
    reassigned and counters still correct.
- **P2** (`MODES=asyncev`): a QP event left unread at dump is read
  after restore.
- **Kernel's CQ arm-state harness:** the holder needs CQs in the armed,
  solicited, fired and never-armed states, held until the dump.
  `uverbs_ctx_holder` grows those modes for the kernel agent's script.

## Asks for the kernel agent

Status at kernel 093e6b62aa01: asks 1 and 3 landed with phase 1
(0c68ae533dff, 5abb74ebcfd5, caa71e2ba20f). Ask 4 landed as
`user_handle` in core `CHECKPOINT_QUERY_EVENTS` instead of per driver,
which S1 uses; the per-driver attributes are not needed. Ask 2 landed
as `mmap:` lines in the uverbs cdev fdinfo (093e6b62aa01).

1. **A device identifier in event file fdinfo,** for example `ibdev:`
   with the device name, or the ibdev index. `ctxn` is per ibdev, so a
   process with contexts on two devices can have two event files
   with the same `ctxn`, and fdinfo cannot say which context each
   belongs to. The uverbs cdev's device comes from its `rdev`; anon
   event files have none. All three file types print fdinfo through
   `ib_uverbs_fd_show_fdinfo()`, so one line there covers them.
   Landed as `ibdev` and `ibdev_index`.
2. **Which context owns each mmap,** for more than one context per VF:
   a per-ufile query (or fdinfo) listing the `vm_start` of each live
   mapping on the ufile's `umaps` list. Restore's `UPDATE_VMA_MAP` can
   then route each UAR VMA to its context instead of by the shared
   cdev path. Landed as one `mmap:` line per mapping on `umaps`
   (start, end, byte offset), which the mlx5 vfmig plugin uses.
3. **The phase 1 ABI as numbers:** object, method and attribute IDs, and
   the `struct ib_uverbs_uobj_events` layout, so CRIU's UAPI shim can
   copy them, as it does for RESTORE_CQ today.
4. **CQ `user_handle` from the per-driver QUERY_CQ** (superseded by
   `CHECKPOINT_QUERY_EVENTS`; kept for the record).
   Same pattern as QUERY_QP's `RESP_USER_HANDLE`
   (`vfmig_uctx.c:919/964`, `rxe_migrate.c:316/424`): a `PTR_OUT` u64
   holding `cq->uobject->uevent.uobject.user_handle`. `struct
   ib_ucq_object` is private to core, so this likely needs an
   `ib_cq_user_handle()` accessor next to `ib_qp_user_handle()`.
   - mlx5: `MLX5_IB_ATTR_VFMIG_QUERY_CQ_RESP_USER_HANDLE`, the next ID
     after `MLX5_IB_ATTR_VFMIG_QUERY_CQ_RESP_FLAGS`
     (`(1 << UVERBS_ID_NS_SHIFT) + 5`).
   - rxe: `RXE_IB_ATTR_QUERY_CQ_RESP_USER_HANDLE`, the next ID after
     `RXE_IB_ATTR_QUERY_CQ_RESP_CQE_IMAGE` (`(1 << UVERBS_ID_NS_SHIFT) +
     3`).

   CRIU sends both as `MANDATORY`, so dumping on a kernel without them
   fails with `-EPROTONOSUPPORT` instead of writing an image whose
   restored CQs would report events with a zero tag. S1 lands once the
   kernel has them.
