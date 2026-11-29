# Cabassou protocol

`Server<B>` serves a `cabassou_virtio::lifecycle::Backend`. Device libraries
implement the backend interface without depending on this crate. Their binaries
acquire resources and choose sandbox policy before constructing the server.
The optional `standalone` feature provides that common executable startup;
its configuration transfer is not part of vhost-user.

## Standard vhost-user

Messages use QEMU's [vhost-user protocol](https://www.qemu.org/docs/master/interop/vhost-user.html):
the native-endian 12-byte request/flags/size header, ordinary request payloads,
and ordered native resource attachments. Feature negotiation, memory regions,
ring configuration, kick/call notifications, configuration access and reset keep
their standard meanings. Unsupported features are not advertised. There is no
device-specific RPC protocol.

Unix connections use a local stream socket with `SCM_RIGHTS`. Linux notifications
use eventfd; macOS notifications use QEMU's pipe convention. Windows connections
use the ALPC binding below. These are explicit public modules, `unix` and `alpc`,
with different native resource types; they implement the shared framed `Channel`
interface for the server.

The server maps the frontend's original RAM backing. It does not copy guest
memory. `Server::serve` is unsafe because the frontend must keep the backing
committed and stable and synchronize conflicting host aliases. Mapping owners
remain alive until queue work drains and workers retire, including on an error
or disconnect. Device and ring typestates enforce configuration, quiescence and
retirement inside the server; runtime wire requests select those transitions.

## Windows ALPC binding

This is a proposed transport binding, not an upstream QEMU specification or an
implementation already supported by stock QEMU. It is qualified with the native
Windows Rust target. MinGW builds have not been qualified.

One ALPC datagram contains one complete, unchanged vhost-user header and payload.
Native handles travel in ALPC handle attributes, in the same order as the file
descriptors in the Unix binding. Handles are never encoded as process-local
integers in a vhost-user payload. The binding works in either direction.

The Windows equivalents of the resources used by these backends are:

- Memory-region attachments: committed, writable pagefile section handles. The
  existing memory-region offset and length select a view of that section.
- Kick/call attachments: auto-reset event handles, with wait or signal authority
  as appropriate. Notifications are coalescible wakeups; virtqueue indices carry
  the actual work count.

ALPC retains resources for queued messages and installs owned receiver handles.
The sender retains its own handles. An accepted send does not prove that the
peer received or processed the request; ordinary vhost-user reply rules still
apply. No extra receipt-acknowledgement protocol, lifetime pipe, process-handle
exchange, or cross-process `DuplicateHandle` authority is required. Received
handles are closed on message rejection and when their owners retire. Native
message continuations are released after resource adoption.

A disconnected connection cannot be resumed. Pending operations fail and local
queue owners stop and join before their mappings are released. The transport
does not require either process to kill its peer. Starting processes, retaining
AppContainer export grants and waiting for child exit are executable policy.

Endpoint discovery and authorization are also local policy. The provided
listener uses an object-manager path and checks the kernel-supplied peer's
AppContainer SID, or user SID for an unconfined peer. The standalone Windows
binary writes its endpoint to a caller-selected rendezvous file. Neither that
file format nor Cabassou's process startup is required by this wire binding.

The implementation uses `NtAlpc*` and `Alpc*` functions in `ntdll.dll`, with private
native declarations for interfaces not exposed by the regular Win32 SDK. This
is an additional Windows API maintenance obligation. This implementation bounds
each message at 60 KiB and each attachment list at 240 handles; these are local
limits, not newly assigned vhost-user constants. Native tests exercise resource
transfer, disconnect and rejected-message cleanup independently of a VMM.

## Optional device discovery

This separate, private extension lets a generic frontend discover the configured
backend's virtio identity and transport geometry over its existing connection.
It is independent of ALPC and shared ISR. Standard vhost-user still negotiates
features and reads configuration contents; it does not supply these three facts.

The experimental identifiers are protocol feature bit 62 and request
`0xffff0002` (`EXPERIMENT_GET_DEVICE_INFO`). They are **unassigned private values**;
peers must independently agree to this extension before negotiating the bit.
An unmodified frontend such as QEMU does not select it and uses ordinary
vhost-user without a discovery exchange.

After negotiating the bit, the frontend sends an empty request with no resources.
The reply has no resources and contains, in native byte order:

- `u32` virtio device ID (nonzero).
- `u32` configuration-space size in bytes (0–256).
- One `u16` maximum queue size per queue, in queue-index order. Each is a nonzero
  power of two; there are 1–256 queues. The payload length determines the count.

These values are fixed for the connection, including across device resets.
When `MQ` is negotiated, `GET_QUEUE_NUM` must agree with this queue count.
The frontend discovers them before allocating its guest-facing transport, then
uses ordinary vhost-user messages to configure memory and queues. A descriptor
does not grant placement, memory or interrupt authority. No new launch or
process-management messages are introduced.

## Optional shared interrupt status

The shared-ISR mechanism is a separate, private protocol extension. ALPC does
not require it, and Unix peers can use it too. Unmodified QEMU does not negotiate
it; the QEMU integration tests use ordinary call notifications.

The current experimental identifiers are protocol feature bit 63 and request
`0xffff0001` (`EXPERIMENT_SET_ISR`). They are **unassigned private values** and
must not be used with an unrelated peer merely because it advertises bit 63.
Both peers must independently agree to this extension and negotiate that bit.

After establishing ownership, and before starting device workers, the frontend
sends an empty `EXPERIMENT_SET_ISR` payload with one writable memory attachment.
The attachment supplies at least 4,096 committed bytes; offset zero is an aligned
native-endian atomic `u32`, initially zero. It is host-only memory, not guest RAM.
On Linux the attachment is exactly one 4,096-byte memfd sealed against growth
and shrinkage. On Windows it is a writable pagefile section. This implementation
does not advertise the extension on macOS.

After publishing used buffers under the ordinary virtqueue ordering rules, the
backend atomically sets bit 0. It signals the ordinary call endpoint only when
that bit changes from zero to one. The frontend exposes that status to the
guest's interrupt-status register and atomically clears the acknowledged bits.
All aliases use aligned `AtomicU32` accesses; the current implementation uses
sequential consistency. A publication concurrent with acknowledgement either
remains pending or produces a fresh call notification.

Bit 1 has the virtio configuration-status meaning; the current backend sets only
bit 0. This extension does not add asynchronous configuration notifications.
Other bits remain zero. `RESET_DEVICE` releases the backend's status mapping;
a subsequent run must install it again. Without negotiation, every required
notification uses the ordinary call endpoint and no shared status map is needed.

The extension permits an MMIO frontend to expose used-buffer status without an
extra parent-side notification relay. It does not transfer PCI/MMIO register
routing or device placement into the backend.
