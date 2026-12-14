#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <errno.h>
#include <dispatch/dispatch.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/IOMessage.h>
#include <mach/mach.h>
#include <pthread.h>
#include <poll.h>
#include <sys/stat.h>
#include <time.h>

// Protocol

enum {
  CMD_PROBE = 0,          // probe devices, returns count
  CMD_MAP_BAR = 1,        // map PCI BAR, returns size
  CMD_MAP_SYSMEM_FD = 2,  // alloc DMA memory, returns fd via SCM_RIGHTS
  CMD_CFG_READ = 3,       // read PCI config space
  CMD_CFG_WRITE = 4,      // write PCI config space
  CMD_RESET = 5,          // reset device
  CMD_MMIO_READ = 6,      // bulk read from BAR
  CMD_MMIO_WRITE = 7,     // bulk write to BAR
  CMD_MAP_SYSMEM = 8,     // map system memory
  CMD_SYSMEM_READ = 9,    // bulk read from system memory
  CMD_SYSMEM_WRITE = 10,  // bulk write to system memory
  CMD_RESIZE_BAR = 11,    // resize bar (noop)
  CMD_UNMAP_SYSMEM = 15,  // give a DMA block back: arg0 = block index (resp1 of the call that made it)
  CMD_MAP_FD = 16,        // DMA map a range of client memory: fd via SCM_RIGHTS, arg0 = offset, arg1 = size (multiples of 16 KiB)
  CMD_RESET_LINK = 17,    // reset the PCIe link: arg0 = level, arg1 = type (0: query), arg2 = options
  CMD_FEATURES = 18,      // what this server can do (see below): arg0 = the client's protocol version
  CMD_RING_SETUP = 19,    // shared-memory command ring: arg0 = bytes, the shm fd comes with the request
  CMD_RING_KICK = 20,     // wake the server out of its sleep (no answer)
  RESP_OK = 0, RESP_ERR = 1,
  FEAT_FEATURES = 1u << 0,   // CMD_FEATURES itself
  FEAT_WC_BAR0 = 1u << 2,    // the dext maps a BAR write-combined for the user-client memory type WC_BAR_TYPE | bar
  FEAT_QOS_SPIN = 1u << 3,   // the serving thread runs at QOS_CLASS_USER_INTERACTIVE and honours TINYGPU_SPIN_US
  FEAT_RING = 1u << 4,       // CMD_RING_SETUP / CMD_RING_KICK
  PROTO_VERSION = 1,
  WC_BAR_TYPE = 0xF0000100u, // IOConnectMapMemory64 type of a write-combined BAR: WC_BAR_TYPE | bar (plain types stay `bar`; DMA types are sizes < 2047 MiB)
  // ring layout (the notes below), bytes
  RING_MAGIC_OFF = 0, RING_VERSION_OFF = 8, RING_REQ_HEAD = 128, RING_REQ_TAIL = 256, RING_RSP_HEAD = 384, RING_RSP_TAIL = 512, RING_SRV_STATE = 640,
  RING_HDR_BYTES = 16384, RING_MIN_CAP = 4096, RING_MAX_BYTES = 256 << 20,
};

// Features and the fast path (additive: an old server answers (1, 0, 0) to 18, a new one sets resp1 != 0). The client sends its protocol version in arg0.
//   FEATURES: status 0, resp0 = the IORegistryEntryID of the `tinygpu` service (0 = unknown; a second process can find the very service with
//     IORegistryEntryIDMatching), resp1 = version << 32 | feature bits. An old server's answer has resp1 = 0: no features, find the service by name.
//   FEAT_WC_BAR0: the dext answered selector 6 (Features) with bit 0: a user client of the dext can map BAR b write-combined with IOConnectMapMemory64
//     type WC_BAR_TYPE | b (bulk BAR0 stores; BAR2 doorbells and BAR5 registers keep the plain type). Only a process that may open the dext itself can use it.
//   FEAT_QOS_SPIN: the serving thread runs at QOS_CLASS_USER_INTERACTIVE. TINYGPU_SPIN_US=n (default 0) makes the server poll its socket for n microseconds
//     after each answer before it blocks, which saves the wake-up of a dense request stream (a request after a longer pause still finds it asleep).

// Shared-memory command ring (additive: FEAT_RING; an old server answers (1, 0, 0) to 19 and 20). For a client that polls: MMIO and config requests need no
// syscall and no wake-up while the server is busy. The socket stays: DMA, features, link reset, and EOF detection (the server frees everything when it closes).
//   CMD_RING_SETUP: arg0 = bytes, the fd of a POSIX shm object of at least that size comes with the request (SCM_RIGHTS), created by the client and zero-filled apart
//     from its static header (below). The server maps it, checks the header, closes the fd. Status 0: resp0 = bytes, resp1 = 1. Refused: status 1, resp1 = 1,
//     resp0 = a kern_return_t-like code (0xE00002C2 bad header / size, 0xE00002D5 a ring is already set up). One ring per connection, until it closes.
//     The client must not shrink the object while it is set up (the server would take a SIGBUS).
//   Layout (little endian, u64 words are the only shared words, each alone in a 128-byte line):
//     0 u64 magic RING_MAGIC | 8 u32 version = 1, u32 req_cap, u32 rsp_cap (bytes, powers of two >= RING_MIN_CAP), u32 data_off = RING_HDR_BYTES
//     128 req_head (client)  256 req_tail (server)  384 rsp_head (server)  512 rsp_tail (client)  640 srv_state (server; the client CASes 1 -> 2)
//     data_off: the request byte ring (req_cap bytes), then the response byte ring (rsp_cap bytes). All four counters are monotonic byte counts, a byte lives at
//     (count & (cap - 1)); a producer stores its head with release after the bytes, a consumer its tail with release after it read them.
//   The request ring carries the socket's byte stream: 33-byte requests (MMIO_WRITE followed by its arg1 payload bytes) back to back, no padding; a request or a
//     payload may be longer than the ring (the consumer drains while the producer fills). The response ring carries the answers: a 17-byte response, and for a
//     successful MMIO_READ its resp0 bytes. Only MMIO_READ, MMIO_WRITE (posted, no answer), CFG_READ, CFG_WRITE, RESIZE_BAR and RESET are served from the ring; anything
//     else gets (1, 0, 0) there. A client that has a ring sends those commands ONLY there (the order between the two channels is not defined) and everything else
//     on the socket, one request at a time with its answer awaited; a socket request is served after the ring entries published before it.
//   Sleeping: the server polls the ring for TINYGPU_SPIN_US after the last request (default 200 when a ring exists), then stores srv_state = 1, fences, looks at the
//     ring once more and blocks in recvmsg. A client that published (req_head, then a full fence; an atomic add does it) and then finds srv_state == 1 CASes it to 2
//     and sends one CMD_RING_KICK request (33 bytes like any request, no answer, nothing else on the socket is affected); the server drops it on waking.
//   Waiting for an answer: the client polls rsp_head; the server never sleeps while an answer is pending. If the client goes away the server sees EOF on the socket,
//     serves what is in the ring, then cleans up like for any disconnect.

typedef struct { uint8_t cmd; uint32_t dev_id, bar; uint64_t arg0, arg1, arg2; } __attribute__((packed)) request_t;
typedef struct { uint8_t status; uint64_t resp0, resp1; } __attribute__((packed)) response_t;

// MMIO_READ / MMIO_WRITE: the BAR offset must be a multiple of 4; a length may end in a 1-3 byte tail. Large transfers stream in 64 KiB
// chunks on both the socket and the ring, and an MMIO_WRITE longer than BULK_BUF_SIZE (64 MiB) drops the connection as a protocol violation.
// Releasing DMA memory (all additive: an old client never sends 15 or 16, an old server answers (1, 0, 0) to them). Needs a dext with ReleaseDMA.
// A block is a live MAP_SYSMEM_FD / MAP_FD answer; its index (resp1 of that answer) is the lowest free slot, at most MAX_SYSMEM are live, and it is reused.
//   UNMAP_SYSMEM: status 0, resp0 = bytes released, resp1 = 1. Refused: status 1, resp1 = 1, resp0 = the kern_return_t (0xE00002C2 no such block,
//     0xE00002C7 dext without ReleaseDMA); the block stays live. Status 1 with resp1 = 0 is an old server: the client should not ask again.
//   MAP_FD: the fd of a POSIX shm object the client owns comes with the request (SCM_RIGHTS), nothing is written into it. Response: status 0,
//     resp0 = bytes mapped, resp1 = block index, then a payload: u64 nseg, nseg (iova, length) pairs. Failure: status 1, no payload.
// UNMAP removes the IOMMU mapping, a device that touches the range afterwards faults (an AMD SDMA engine may hang until a power cycle). The server
// cannot check: the client must first idle every engine that can reach the block and remove its own device mappings (GPU PTEs and TLB flush).
// The total live DMA is still capped by the aperture of the Thunderbolt PCIe controller's DART (about 2047 MiB): this time-multiplexes it.

// Link reset (additive: an old server answers (1, 0, 0) to 17, a new one always sets resp1 = 1). A dead Thunderbolt / PCIe link can be reset without a replug.
// IOPCIDevice::Reset(type, options) on a nub toggles the secondary bus reset of that nub's PARENT bridge, so it resets everything below that bridge.
//   level 0: the GPU's nub (dext selector 5 of the GPU user client). level k >= 1: the k-th IOPCIDevice above the GPU nub that has a `tinygpubridge` dext
//   child (the TinyGPUBridge personality of the dext, only bound to bridge nubs when the dext holds the bridge entitlement), reached through a user client
//   opened for this request only and closed right after it, nothing is held between requests.
//   type = 0 is a query, nothing is reset: status 0, resp0 = number of levels above the GPU the server can see (valid levels are 0..resp0), resp1 = 1.
//   type != 0 (tIOPCIDeviceResetTypes: 1 hot reset, 2 warm, 4 warm disable, 8 warm enable, 0x10 function), options (1: terminate the nubs below the bridge and
//     re-probe the bus): status 0, resp0 = 0, resp1 = 1. Failed: status 1, resp1 = 1, resp0 = the kern_return_t (0xE00002C0 no bridge dext at that level,
//     0xE00002C7 a GPU dext without selector 5, the IOServiceOpen error if the bridge user client does not open, else what Reset returned).
// Success does not prove the device came back: IOPCIDevice::Reset ignores the result of its wait for the link. With options & 1 the dext terminates
// asynchronously and this server exits after it answered (the client sees the connection close).

// Constants and state

#define BULK_BUF_SIZE (64 << 20)
#define MAX_BARS 6
#define MAX_SYSMEM 128           // live DMA blocks per client
#define MAP_FD_ALIGN (16 << 10)
#define MAX_SEGMENTS 32          // the dext's IODMACommand answer
#define KR_NO_DEVICE    0xE00002C0u   // kIOReturnNoDevice
#define KR_BAD_ARGUMENT 0xE00002C2u   // kIOReturnBadArgument
#define KR_UNSUPPORTED  0xE00002C7u   // kIOReturnUnsupported
#define KR_BUSY         0xE00002D5u   // kIOReturnBusy
#define RING_MAGIC 0x5447524E47000001ull // "TGRNG", version 1
#define RING_SPIN_NS 200000ull           // how long the server polls the ring after the last request before it sleeps
#define RING_STALL_NS 30000000000ull     // how long it waits for a client that does not move a ring word
#define IO_CHUNK (64 << 10)              // stream BAR reads and writes in chunks instead of staging the whole request
#define RELEASE_MAGIC 0x52454C444D410001ull // the dext appends (RELEASE_MAGIC, slot) to its address table when it has ReleaseDMA
#define MAX_REGISTRY_HOPS 32          // parents followed from the tinygpu service when looking for bridge dexts
#define BRIDGE_DEXT_NAME "tinygpubridge"

static _Alignas(16) uint8_t g_bulk_buf[BULK_BUF_SIZE];
static io_connect_t g_conn = IO_OBJECT_NULL;
static int g_spin_set;          // TINYGPU_SPIN_US was given
static int g_client_active = 0;
static uint64_t g_reg_id;       // IORegistryEntryID of the tinygpu service (0 = unknown)
static uint64_t g_spin_ns;      // TINYGPU_SPIN_US in ns
static volatile int g_terminating = 0, g_exit_pending = 0; // a link reset with the terminate option is in flight / the dext went away meanwhile

static struct { mach_vm_address_t addr; mach_vm_size_t size; } g_bars[MAX_BARS];
// a live block: made by MAP_SYSMEM_FD (shm_fd >= 0, the server owns the shm object) or MAP_FD (shm_fd = -1, the client owns the memory)
static struct { mach_vm_address_t addr; mach_vm_size_t size; int live, shm_fd; int64_t dext_slot; char shm_name[32]; } g_sysmem[MAX_SYSMEM];

// Utilities

static int recvall(int fd, void *buf, size_t len) {
  for (size_t off = 0; off < len; ) {
    ssize_t r = recv(fd, (uint8_t*)buf + off, len - off, 0);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) return -1;
    off += r;
  }
  return 0;
}

static int send_all(int fd, const void *buf, size_t len) {
  for (size_t off = 0; off < len; ) {
    ssize_t r = send(fd, (const uint8_t*)buf + off, len - off, 0);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) return -1;
    off += r;
  }
  return 0;
}

// MMIO requires 32-bit aligned volatile accesses
static void mmio_copy(void *dst, void *src, size_t len) {
  volatile uint32_t *d = dst, *s = src;
  for (size_t i = 0; i < len / 4; i++) d[i] = s[i];
  for (size_t i = len & ~3; i < len; i++) ((volatile uint8_t*)dst)[i] = ((volatile uint8_t*)src)[i];
}

// one request; an fd that came with it (SCM_RIGHTS) goes to *out_fd, else -1. 0 on a whole request, -1 on EOF or error.
static int recv_request(int fd, request_t *req, int *out_fd) {
  char cmsgbuf[CMSG_SPACE(sizeof(int) * 4)];
  struct iovec iov = {req, sizeof(*req)};
  struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = cmsgbuf, .msg_controllen = sizeof(cmsgbuf)};
  *out_fd = -1;
  ssize_t r;
  while ((r = recvmsg(fd, &msg, 0)) < 0 && errno == EINTR);
  if (r <= 0) return -1;
  int got_fd = -1;
  for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
    if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS || c->cmsg_len < CMSG_LEN(sizeof(int))) continue;
    size_t nfds = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
    const int *fds = (const int*)CMSG_DATA(c);
    for (size_t i = 0; i < nfds; i++) {
      if (got_fd < 0) got_fd = fds[i];
      else close(fds[i]); // one descriptor per request: close extras so an SCM_RIGHTS cannot leak them
    }
  }
  if (msg.msg_flags & MSG_CTRUNC) {
    if (got_fd >= 0) close(got_fd);
    return -1;
  }
  for (size_t off = r; off < sizeof(*req); ) {
    ssize_t n;
    do { n = recv(fd, (uint8_t*)req + off, sizeof(*req) - off, 0); } while (n < 0 && errno == EINTR);
    if (n <= 0) { if (got_fd >= 0) close(got_fd); return -1; }
    off += (size_t)n;
  }
  *out_fd = got_fd;
  return 0;
}

static int send_response(int fd, response_t *resp, int send_fd) {
  char cmsgbuf[CMSG_SPACE(sizeof(int))];
  struct iovec iov = {resp, sizeof(*resp)};
  struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};

  if (send_fd >= 0) {
    msg.msg_control = cmsgbuf;
    msg.msg_controllen = sizeof(cmsgbuf);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    *cmsg = (struct cmsghdr){.cmsg_level = SOL_SOCKET, .cmsg_type = SCM_RIGHTS, .cmsg_len = CMSG_LEN(sizeof(int))};
    memcpy(CMSG_DATA(cmsg), &send_fd, sizeof(int));
  }
  size_t left = sizeof(*resp);
  while (left) {
    ssize_t n = sendmsg(fd, &msg, 0);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return -1;
    iov.iov_base = (uint8_t*)iov.iov_base + n;
    iov.iov_len -= (size_t)n;
    left -= (size_t)n;
    msg.msg_control = NULL; // the descriptor travels once, with the first bytes sent
    msg.msg_controllen = 0;
  }
  return 0;
}

static int send_response_data(int fd, response_t *resp, const void *data, size_t len) {
  struct iovec iov[2] = {{resp, sizeof(*resp)}, {(void*)data, len}};
  struct msghdr msg = {.msg_iov = iov, .msg_iovlen = len ? 2 : 1};
  while (msg.msg_iovlen) {
    ssize_t n = sendmsg(fd, &msg, 0);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return -1;
    size_t sent = n;
    while (msg.msg_iovlen && sent >= msg.msg_iov->iov_len) {
      sent -= msg.msg_iov->iov_len;
      msg.msg_iov++;
      msg.msg_iovlen--;
    }
    if (msg.msg_iovlen) {
      msg.msg_iov->iov_base = (uint8_t*)msg.msg_iov->iov_base + sent;
      msg.msg_iov->iov_len -= sent;
    }
  }
  return 0;
}

static void send_error(int fd, const char *msg) {
  response_t resp = {.status = RESP_ERR, .resp0 = strlen(msg)};
  if (!send_response(fd, &resp, -1)) send_all(fd, msg, strlen(msg));
}

static uint64_t now_ns(void) { return clock_gettime_nsec_np(CLOCK_UPTIME_RAW); }

// TINYGPU_SPIN_US: after an answer, poll the socket for this long before blocking in recvmsg (a request that arrives meanwhile is picked up without a wake-up)
static void spin_for_request(int fd) {
  if (!g_spin_ns) return;
  uint64_t since = now_ns();
  for (unsigned i = 0;; i++) {
    char b;
    ssize_t r = recv(fd, &b, 1, MSG_PEEK | MSG_DONTWAIT);
    if (r >= 0 || (errno != EAGAIN && errno != EINTR)) return; // data, EOF or an error: recv_request deals with it
    if ((i & 15) == 15 && now_ns() - since > g_spin_ns) return;
  }
}

// Driver interface

static void on_disconnect(void *refcon, io_service_t svc, uint32_t msg, void *arg) {
  if (msg != kIOMessageServiceIsTerminated) return;
  __atomic_store_n(&g_exit_pending, 1, __ATOMIC_SEQ_CST);
  if (!__atomic_load_n(&g_terminating, __ATOMIC_SEQ_CST)) _exit(0); // else end_link_reset exits once the answer of the reset that terminates the dext went out
}

static io_connect_t open_tinygpu(void) {
  static io_object_t notif;
  io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceNameMatching("tinygpu"));
  if (!svc) return IO_OBJECT_NULL;

  if (!notif) {
    IONotificationPortRef port = IONotificationPortCreate(kIOMainPortDefault);
    IONotificationPortSetDispatchQueue(port, dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0));
    IOServiceAddInterestNotification(port, svc, kIOGeneralInterest, on_disconnect, NULL, &notif);
  }

  io_connect_t conn;
  kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &conn);
  uint64_t id = 0;
  g_reg_id = IORegistryEntryGetRegistryEntryID(svc, &id) == KERN_SUCCESS ? id : 0;
  IOObjectRelease(svc);
  return kr == KERN_SUCCESS ? conn : IO_OBJECT_NULL;
}

static int dext_rpc(uint32_t sel, uint64_t *in, uint32_t in_cnt, uint64_t *out_val) {
  uint64_t out[2];
  uint32_t out_cnt = 2;
  if (IOConnectCallMethod(g_conn, sel, in, in_cnt, NULL, 0, out, &out_cnt, NULL, NULL) != KERN_SUCCESS) return -1;
  if (out_val) *out_val = out[0];
  return 0;
}

// selector 6 of the dext's user client (Features): bit 0 = it maps a BAR write-combined for the type WC_BAR_TYPE | bar. A dext without it answers kIOReturnUnsupported.
static int dext_has_wc(void) {
  static int cached = -1; // the dext's feature bits do not change while it is loaded
  if (cached >= 0) return cached;
  uint64_t v = 0;
  cached = dext_rpc(6, NULL, 0, &v) == 0 && (v & 1);
  return cached;
}

static uint32_t dext_call(uint32_t sel, uint64_t *in, uint32_t in_cnt) {
  uint64_t out[2];
  uint32_t out_cnt = 2;
  return IOConnectCallMethod(g_conn, sel, in, in_cnt, NULL, 0, out, &out_cnt, NULL, NULL);
}

static int map_bar(uint32_t bar, response_t *resp) {
  if (bar >= MAX_BARS) return -1;
  if (!g_bars[bar].addr && IOConnectMapMemory64(g_conn, bar, mach_task_self(), &g_bars[bar].addr, &g_bars[bar].size, kIOMapAnywhere)) return -1;
  resp->resp0 = g_bars[bar].addr;
  resp->resp1 = g_bars[bar].size;
  return 0;
}

static int free_slot(void) {
  for (int i = 0; i < MAX_SYSMEM; i++) if (!g_sysmem[i].live) return i;
  return -1;
}

// PrepareDMA fills the table with (address, length) pairs ended by (0, 0); a dext with ReleaseDMA adds (RELEASE_MAGIC, its slot number)
static int64_t table_dext_slot(const uint64_t *tab, size_t n, uint32_t *nseg) {
  size_t i = 0;
  while (i + 1 < n && (tab[i] || tab[i + 1])) i += 2;
  if (nseg) *nseg = (uint32_t)(i / 2);
  return (i + 3 < n && tab[i + 2] == RELEASE_MAGIC) ? (int64_t)tab[i + 3] : -1;
}

static int map_sysmem_fd(uint64_t size, int contiguous, response_t *resp, int *out_fd) {
  int idx = free_slot();
  if (idx < 0) return -1;
  int fd = -1;
  void *ptr = MAP_FAILED;
  char shm_name[32];

  // page-align, min 16KB for IOMemoryDescriptor
  if (size > (uint64_t)INT64_MAX - 0xfff) return -1;
  size_t alloc_sz = (size + 0xfff) & ~0xfff;
  if (alloc_sz < 0x4000) alloc_sz = 0x4000;

  snprintf(shm_name, sizeof(shm_name), "/tinygpu_%d", idx);
  shm_unlink(shm_name);
  if ((fd = shm_open(shm_name, O_CREAT | O_RDWR, 0600)) < 0) goto fail;
  if (ftruncate(fd, alloc_sz) < 0) goto fail;
  if ((ptr = mmap(NULL, alloc_sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0)) == MAP_FAILED) goto fail;

  // PrepareDMA writes physical addresses to output buffer, copy to shared mem
  uint8_t paddr_buf[8192] = {0};
  size_t out_sz = sizeof(paddr_buf);
  if (IOConnectCallStructMethod(g_conn, 3, ptr, alloc_sz, paddr_buf, &out_sz) != KERN_SUCCESS || out_sz > sizeof(paddr_buf)) goto fail;
  int64_t dext_slot = table_dext_slot((uint64_t*)paddr_buf, out_sz / 8, NULL);
  memcpy(ptr, paddr_buf, out_sz);

  g_sysmem[idx] = (typeof(g_sysmem[idx])){.addr = (mach_vm_address_t)ptr, .size = alloc_sz, .live = 1, .shm_fd = fd, .dext_slot = dext_slot};
  strncpy(g_sysmem[idx].shm_name, shm_name, sizeof(g_sysmem[idx].shm_name));

  *resp = (response_t){.resp0 = alloc_sz, .resp1 = idx};
  *out_fd = fd;
  return 0;

fail:
  if (ptr != MAP_FAILED) munmap(ptr, alloc_sz);
  if (fd >= 0) close(fd);
  shm_unlink(shm_name);
  return -1;
}

// DMA map [off, off + size) of a client's shm object: nothing is written into it, the address table goes to the client in the response
static int map_fd(int cfd, uint64_t off, uint64_t size, response_t *resp, uint64_t *tab, uint32_t *nseg) { // tab: 1 + 2 * MAX_SEGMENTS words
  int idx = free_slot();
  struct stat st;
  if (cfd < 0 || idx < 0 || !size || (off | size) % MAP_FD_ALIGN || off > INT64_MAX || size > INT64_MAX - off) return -1;
  // a mapping past the end of the object would fault on first touch, in the server or in the DMA engine
  if (fstat(cfd, &st) || st.st_size < 0 || off + size > (uint64_t)st.st_size) return -1;
  void *ptr = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, cfd, off);
  if (ptr == MAP_FAILED) return -1;

  uint8_t paddr_buf[8192] = {0};
  size_t out_sz = sizeof(paddr_buf);
  if (IOConnectCallStructMethod(g_conn, 3, ptr, size, paddr_buf, &out_sz) != KERN_SUCCESS || out_sz > sizeof(paddr_buf)) { munmap(ptr, size); return -1; }
  int64_t dext_slot = table_dext_slot((uint64_t*)paddr_buf, out_sz / 8, nseg);
  if (*nseg > MAX_SEGMENTS) { // not what the dext answers: undo the mapping and the dext slot instead of leaking them until disconnect
    if (dext_slot >= 0) { uint64_t slot = (uint64_t)dext_slot; dext_call(4, &slot, 1); }
    munmap(ptr, size);
    return -1;
  }
  g_sysmem[idx] = (typeof(g_sysmem[idx])){.addr = (mach_vm_address_t)ptr, .size = size, .live = 1, .shm_fd = -1, .dext_slot = dext_slot};
  tab[0] = *nseg;
  memcpy(tab + 1, paddr_buf, *nseg * 16);

  *resp = (response_t){.resp0 = size, .resp1 = idx};
  return 0;
}

// status 0: released; status 1 with resp1 = 1: understood but refused, resp0 = kern_return_t. A server without this command answers status 1 with resp1 = 0.
static void unmap_sysmem(uint64_t idx, response_t *resp) {
  resp->resp1 = 1;
  if (idx >= MAX_SYSMEM || !g_sysmem[idx].live) { resp->status = 1; resp->resp0 = KR_BAD_ARGUMENT; return; }
  if (g_sysmem[idx].dext_slot < 0) { resp->status = 1; resp->resp0 = KR_UNSUPPORTED; return; }
  uint64_t slot = g_sysmem[idx].dext_slot;
  uint32_t kr = dext_call(4, &slot, 1);
  if (kr != KERN_SUCCESS) { resp->status = 1; resp->resp0 = kr; return; } // still mapped, still live
  munmap((void*)g_sysmem[idx].addr, g_sysmem[idx].size);
  if (g_sysmem[idx].shm_fd >= 0) { close(g_sysmem[idx].shm_fd); shm_unlink(g_sysmem[idx].shm_name); }
  resp->resp0 = g_sysmem[idx].size;
  memset(&g_sysmem[idx], 0, sizeof(g_sysmem[idx]));
}

// The `tinygpubridge` service (a TinyGPUBridge dext) of the level-th IOPCIDevice above the GPU's nub that has one, level >= 1; IO_OBJECT_NULL if there is none.
// Registry walk: from the tinygpu service up the service plane (the parent of the dext is the GPU's nub, the parent of a nub is the IOPCI2PCIBridge driver of
// its parent bridge, whose parent is the next nub up), no DriverKit API reaches an ancestor nub, only a dext bound to it can reset it. The caller releases it.
static io_service_t find_bridge_dext(uint32_t level) {
  io_registry_entry_t e = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceNameMatching("tinygpu"));
  uint32_t nubs = 0, levels = 0; // IOPCIDevices passed (the first is the GPU's nub, level 0), nubs with a bridge dext passed
  for (int hop = 0; e != IO_OBJECT_NULL && hop < MAX_REGISTRY_HOPS; hop++) {
    io_registry_entry_t parent = IO_OBJECT_NULL;
    kern_return_t kr = IORegistryEntryGetParentEntry(e, kIOServicePlane, &parent);
    IOObjectRelease(e);
    e = kr == KERN_SUCCESS ? parent : IO_OBJECT_NULL;
    if (e == IO_OBJECT_NULL || !IOObjectConformsTo(e, "IOPCIDevice") || nubs++ == 0) continue;

    io_iterator_t it;
    if (IORegistryEntryGetChildIterator(e, kIOServicePlane, &it) != KERN_SUCCESS) continue;
    io_service_t found = IO_OBJECT_NULL;
    for (io_object_t child; found == IO_OBJECT_NULL && (child = IOIteratorNext(it)) != IO_OBJECT_NULL; ) {
      io_name_t name;
      if (IORegistryEntryGetName(child, name) == KERN_SUCCESS && !strcmp(name, BRIDGE_DEXT_NAME) && ++levels == level) found = child;
      else IOObjectRelease(child);
    }
    IOObjectRelease(it);
    if (found != IO_OBJECT_NULL) { IOObjectRelease(e); return found; }
  }
  if (e != IO_OBJECT_NULL) IOObjectRelease(e);
  return IO_OBJECT_NULL;
}

static uint32_t bridge_levels(void) {
  uint32_t n = 0;
  for (io_service_t s; (s = find_bridge_dext(n + 1)) != IO_OBJECT_NULL; n++) IOObjectRelease(s);
  return n;
}

// see the protocol notes above. status 0 on a query or a reset that returned success, else status 1 and resp0 = the kern_return_t. resp1 = 1 always.
static void reset_link(const request_t *req, response_t *resp) {
  uint32_t kr = KERN_SUCCESS;
  resp->resp1 = 1;
  if (!req->arg1) { resp->resp0 = bridge_levels(); return; } // a query opens nothing
  if ((req->arg1 | req->arg2) >> 32) kr = KR_BAD_ARGUMENT;
  else {
    uint64_t in[2] = {req->arg1, req->arg2};
    if (req->arg2 & 1) __atomic_store_n(&g_terminating, 1, __ATOMIC_SEQ_CST);
    if (req->arg0 == 0) kr = dext_call(5, in, 2);
    else {
      io_service_t svc = req->arg0 <= MAX_REGISTRY_HOPS ? find_bridge_dext((uint32_t)req->arg0) : IO_OBJECT_NULL;
      io_connect_t conn;
      if (svc == IO_OBJECT_NULL) kr = KR_NO_DEVICE;
      else {
        kr = IOServiceOpen(svc, mach_task_self(), 0, &conn);
        IOObjectRelease(svc);
        if (kr == KERN_SUCCESS) {
          kr = IOConnectCallMethod(conn, 5, in, 2, NULL, 0, NULL, NULL, NULL, NULL);
          IOServiceClose(conn);
        }
      }
    }
  }
  if (kr != KERN_SUCCESS) { resp->status = 1; resp->resp0 = kr; }
}

// after the answer of a link reset went out: a terminate notification that arrived while it ran ends the server now (the client expects the connection to close)
static void end_link_reset(void) {
  __atomic_store_n(&g_terminating, 0, __ATOMIC_SEQ_CST);
  if (__atomic_load_n(&g_exit_pending, __ATOMIC_SEQ_CST)) _exit(0);
}

static int validate_bar(uint32_t bar, uint64_t off, uint64_t sz) { // off and sz come from the client: 32-bit aligned offset, no wrap
  return (bar < MAX_BARS && g_bars[bar].addr && !(off & 3) && sz <= g_bars[bar].size && off <= g_bars[bar].size - sz && sz <= BULK_BUF_SIZE) ? 0 : -1;
}

// the commands whose answer is one response and nothing else, no fd: the same on the socket and on the ring. 1 if cmd is one of them.
static int simple_cmd(const request_t *req, response_t *resp) {
  switch (req->cmd) {
  case CMD_CFG_READ: {
    uint64_t in[2] = {req->arg0, req->arg1};
    resp->status = dext_rpc(0, in, 2, &resp->resp0) ? 1 : 0;
    return 1;
  }
  case CMD_CFG_WRITE: {
    uint64_t in[3] = {req->arg0, req->arg1, req->arg2};
    resp->status = dext_rpc(1, in, 3, NULL) ? 1 : 0;
    return 1;
  }
  case CMD_RESIZE_BAR: return 1;
  case CMD_RESET:
    resp->status = dext_rpc(2, NULL, 0, NULL) ? 1 : 0;
    return 1;
  }
  return 0;
}

// Shared-memory command ring (see the notes at the top). Single producer, single consumer in each direction; counters are monotonic u64 byte counts.
static struct {
  uint8_t *base; size_t bytes;
  uint64_t req_cap, rsp_cap;      // bytes, powers of two
  uint8_t *req, *rsp;             // the two byte rings
  uint64_t rq_tail, rs_head;      // our own copies of the words only this side writes
  uint64_t spin_ns;               // how long the server polls the ring after the last request before it sleeps
} g_ring;

typedef struct { unsigned spins; uint64_t since; } ring_wait_t; // one wait for the client to move a word (since = 0: it has not started)

#define RING_U64(off) ((uint64_t*)(g_ring.base + (off)))
static inline uint64_t ring_load(size_t off) { return __atomic_load_n(RING_U64(off), __ATOMIC_ACQUIRE); }
static inline void ring_store(size_t off, uint64_t v) { __atomic_store_n(RING_U64(off), v, __ATOMIC_RELEASE); }
static inline void cpu_relax(void) {
#if defined(__aarch64__)
  __asm__ volatile("yield");
#elif defined(__x86_64__)
  __asm__ volatile("pause");
#endif
}

static void ring_teardown(void) {
  if (g_ring.base) munmap(g_ring.base, g_ring.bytes);
  memset(&g_ring, 0, sizeof(g_ring));
}

static int is_pow2(uint64_t v) { return v && !(v & (v - 1)); }

// CMD_RING_SETUP: the client's shm object (fd) is mapped, its header checked. status 0: resp0 = bytes, resp1 = 1. Refused: status 1, resp1 = 1, resp0 = a kern_return_t-like code.
static int ring_setup(uint64_t bytes, int shm_fd, response_t *resp) {
  resp->resp1 = 1;
  uint64_t err = KR_BAD_ARGUMENT;
  struct stat st;
  if (g_ring.base) { err = KR_BUSY; goto fail; }
  if (shm_fd < 0 || bytes < RING_HDR_BYTES + 2 * RING_MIN_CAP || bytes > RING_MAX_BYTES || fstat(shm_fd, &st) || (uint64_t)st.st_size < bytes) goto fail;
  uint8_t *m = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
  if (m == MAP_FAILED) goto fail;
  uint64_t magic, req_cap, rsp_cap, data_off, ver;
  memcpy(&magic, m + RING_MAGIC_OFF, 8);
  uint32_t w[4]; memcpy(w, m + RING_VERSION_OFF, 16);
  ver = w[0]; req_cap = w[1]; rsp_cap = w[2]; data_off = w[3];
  int ok = magic == RING_MAGIC && ver == 1 && data_off == RING_HDR_BYTES && is_pow2(req_cap) && is_pow2(rsp_cap) && req_cap >= RING_MIN_CAP && rsp_cap >= RING_MIN_CAP
    && RING_HDR_BYTES + req_cap + rsp_cap <= bytes;
  for (size_t off = RING_REQ_HEAD; ok && off <= RING_SRV_STATE; off += 128) ok = *(uint64_t*)(m + off) == 0; // a fresh object
  if (!ok) { munmap(m, bytes); goto fail; }
  close(shm_fd);
  g_ring.base = m; g_ring.bytes = bytes; g_ring.req_cap = req_cap; g_ring.rsp_cap = rsp_cap;
  g_ring.req = m + RING_HDR_BYTES; g_ring.rsp = g_ring.req + req_cap;
  g_ring.rq_tail = g_ring.rs_head = 0;
  g_ring.spin_ns = g_spin_set ? g_spin_ns : 200000; // the ring is only worth it when the server polls: default 200 us
  resp->resp0 = bytes;
  return 0;
fail:
  if (shm_fd >= 0) close(shm_fd);
  resp->resp0 = err;
  return -1;
}

static inline uint64_t ring_avail(void) { return ring_load(RING_REQ_HEAD) - g_ring.rq_tail; }

// the client is gone (EOF or a hard socket error); data waiting on the socket (a kick, a request) is not
static int peer_gone(int fd) {
  char b;
  ssize_t r = recv(fd, &b, 1, MSG_PEEK | MSG_DONTWAIT);
  return r == 0 || (r < 0 && errno != EAGAIN && errno != EINTR);
}

// one step of waiting for the client to move a ring word: spin, look at the socket and the clock now and then, sleep a little once it takes long.
// -1: the client is gone or has not moved anything for RING_STALL_NS.
static int ring_stall(int fd, ring_wait_t *w) {
  cpu_relax();
  if (!w->since) w->since = now_ns();
  if (++w->spins & 1023) return 0;
  if (peer_gone(fd) || now_ns() - w->since > RING_STALL_NS) return -1;
  if (w->spins > 8192) usleep(20);
  return 0;
}

// take n bytes (at most ring_avail()) off the request ring
static void ring_pull(void *dst, size_t n) {
  uint64_t t = g_ring.rq_tail, pos = t & (g_ring.req_cap - 1), first = g_ring.req_cap - pos < n ? g_ring.req_cap - pos : n;
  memcpy(dst, g_ring.req + pos, first);
  memcpy((uint8_t*)dst + first, g_ring.req, n - first);
  g_ring.rq_tail = t + n;
  ring_store(RING_REQ_TAIL, t + n);
}

// a posted BAR write streamed out of the ring in aligned chunks, so a payload longer than the ring reaches the BAR while it arrives
static int ring_mmio_write(int fd, const request_t *req) {
  if (req->arg1 > BULK_BUF_SIZE) return -1; // nothing that follows can be told from the next request
  int write = !validate_bar(req->bar, req->arg0, req->arg1);
  uint64_t done = 0;
  ring_wait_t w = {0};
  while (done < req->arg1) {
    uint64_t avail = ring_avail();
    if (avail > g_ring.req_cap) return -1;
    if (!avail) { if (ring_stall(fd, &w)) return -1; continue; }
    size_t remaining = (size_t)(req->arg1 - done);
    size_t n = avail < remaining ? (size_t)avail : remaining;
    if (n > IO_CHUNK) n = IO_CHUNK;
    if (write && n != remaining) n &= ~(size_t)3; // non-final chunks keep the next BAR offset 32-bit aligned; the tail may be 1-3 bytes
    if (!n) { if (ring_stall(fd, &w)) return -1; continue; }
    ring_pull(g_bulk_buf, n);
    if (write) mmio_copy((void*)(g_bars[req->bar].addr + req->arg0 + done), g_bulk_buf, n);
    done += n; w = (ring_wait_t){0};
  }
  return 0;
}

// one answer (header, then data) onto the response ring; waits for the client to make room when it does not fit
static int ring_push(int fd, const void *a, size_t na, const void *b, size_t nb) {
  const uint8_t *p[2] = {a, b};
  size_t n[2] = {na, nb};
  uint64_t h = g_ring.rs_head, cap = g_ring.rsp_cap;
  ring_wait_t w = {0};
  for (int i = 0; i < 2; i++) {
    while (n[i]) {
      uint64_t used = h - ring_load(RING_RSP_TAIL);
      if (used > cap) return -1; // a tail the client could not have written (it is behind the head by more than the ring, or ahead of it)
      uint64_t space = cap - used;
      if (!space) {
        if (h != g_ring.rs_head) { g_ring.rs_head = h; ring_store(RING_RSP_HEAD, h); } // show what is there so the client can read it and make room
        if (ring_stall(fd, &w)) return -1;
        continue;
      }
      size_t k = space < n[i] ? (size_t)space : n[i];
      uint64_t pos = h & (cap - 1), first = cap - pos < k ? cap - pos : k;
      memcpy(g_ring.rsp + pos, p[i], first);
      memcpy(g_ring.rsp, p[i] + first, k - first);
      h += k; p[i] += k; n[i] -= k; w = (ring_wait_t){0};
    }
  }
  g_ring.rs_head = h;
  ring_store(RING_RSP_HEAD, h);
  return 0;
}

// one request that came on the ring (its header is consumed). -1: the client violated the protocol or went away: drop it.
static int ring_handle(int fd, const request_t *req) {
  response_t resp = {0};
  switch (req->cmd) {
  case CMD_MMIO_WRITE:
    return ring_mmio_write(fd, req); // posted: no answer
  case CMD_MMIO_READ:
    if (validate_bar(req->bar, req->arg0, req->arg1)) { resp.status = 1; break; }
    resp.resp0 = req->arg1;
    if (ring_push(fd, &resp, sizeof(resp), NULL, 0)) return -1;
    for (uint64_t off = 0; off < req->arg1; ) {
      size_t n = req->arg1 - off < IO_CHUNK ? req->arg1 - off : IO_CHUNK;
      mmio_copy(g_bulk_buf, (void*)(g_bars[req->bar].addr + req->arg0 + off), n);
      if (ring_push(fd, g_bulk_buf, n, NULL, 0)) return -1;
      off += n;
    }
    return 0;
  default:
    if (!simple_cmd(req, &resp)) resp.status = 1; // everything that needs the socket (fds, DMA, reset link, features) is refused here, like an unknown command
  }
  return ring_push(fd, &resp, sizeof(resp), NULL, 0);
}

// every request that is on the ring now. Returns how many, -1 if the client is gone / misbehaved.
static int ring_drain(int fd) {
  int n = 0;
  for (;;) {
    uint64_t avail = ring_avail();
    if (avail > g_ring.req_cap) return -1; // the head is not a count the client could have written (more than a ring ahead of the tail, or behind it): a broken client, drop it
    if (avail < sizeof(request_t)) break;
    request_t req;
    ring_pull(&req, sizeof(req));
    if (ring_handle(fd, &req)) return -1;
    n++;
  }
  return n;
}

// a CMD_RING_KICK only wakes the server out of its sleep: it is dropped (with an fd someone attached to it)
static int dropped_kick(const request_t *req, int *req_fd) {
  if (req->cmd != CMD_RING_KICK) return 0;
  if (*req_fd >= 0) { close(*req_fd); *req_fd = -1; }
  return 1;
}

// Ring mode replaces the blocking recvmsg of the loop: serve the ring, poll it for g_ring.spin_ns after the last request, then announce the sleep (srv_state = 1)
// and block on the socket, where the client's kick (or any request) wakes us. 0: a socket request is in *req (the ring was drained before it); -1: EOF or an error
// (the ring was drained first, so writes the client posted before it closed still land).
static int ring_service(int fd, request_t *req, int *req_fd) {
  uint64_t since = now_ns();
  for (;;) {
    int n = ring_drain(fd);
    if (n < 0) return -1;
    if (n > 0) { since = now_ns(); continue; } // busy: the socket is looked at once the ring is empty, a request on it is served after the ring entries before it
    char b;
    ssize_t r = recv(fd, &b, 1, MSG_PEEK | MSG_DONTWAIT);
    if (r == 0 || (r < 0 && errno != EAGAIN && errno != EINTR)) { ring_drain(fd); return -1; }
    if (r > 0) { // a kick or a request: the ring entries published before it are behind us
      if (ring_drain(fd) < 0 || recv_request(fd, req, req_fd)) return -1;
      if (dropped_kick(req, req_fd)) continue;
      return 0;
    }
    for (int k = 0; k < 64 && !ring_avail(); k++) cpu_relax();
    if (ring_avail() || now_ns() - since < g_ring.spin_ns) continue;
    __atomic_store_n(RING_U64(RING_SRV_STATE), 1, __ATOMIC_SEQ_CST); // Dekker: announce the sleep, fence, look once more
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (ring_avail()) { __atomic_store_n(RING_U64(RING_SRV_STATE), 0, __ATOMIC_SEQ_CST); continue; }
    int rr = recv_request(fd, req, req_fd);
    __atomic_store_n(RING_U64(RING_SRV_STATE), 0, __ATOMIC_SEQ_CST);
    if (rr) { ring_drain(fd); return -1; }
    if (dropped_kick(req, req_fd)) continue;
    if (ring_drain(fd) < 0) return -1;
    return 0;
  }
}

static void cleanup(void) {
  ring_teardown();
  for (int i = 0; i < MAX_BARS; i++)
    if (g_bars[i].addr) { IOConnectUnmapMemory64(g_conn, i, mach_task_self(), g_bars[i].addr); g_bars[i].addr = 0; }

  for (int i = 0; i < MAX_SYSMEM; i++) {
    if (!g_sysmem[i].live) continue;
    munmap((void*)g_sysmem[i].addr, g_sysmem[i].size);
    if (g_sysmem[i].shm_fd >= 0) { close(g_sysmem[i].shm_fd); shm_unlink(g_sysmem[i].shm_name); }
  }

  memset(g_sysmem, 0, sizeof(g_sysmem));
  if (g_conn != IO_OBJECT_NULL) { IOServiceClose(g_conn); g_conn = IO_OBJECT_NULL; }
}

static void handle_client(int fd) {
  int bufsize = BULK_BUF_SIZE;
  setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufsize, sizeof(bufsize));
  setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufsize, sizeof(bufsize));
  int no_sigpipe = 1;
  setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &no_sigpipe, sizeof(no_sigpipe));
  printf("client connected\n");

  g_conn = open_tinygpu();
  if (g_conn == IO_OBJECT_NULL) {
    fprintf(stderr, "failed to connect to tinygpu driver\n");
    request_t req; recv(fd, &req, sizeof(req), 0);
    send_error(fd, "Driver not available. Check: System Report > PCI for GPU, System Settings > Privacy & Security.");
    return;
  }

  request_t req;
  response_t resp;
  int req_fd;
  for (;;) {
    if (g_ring.base) { if (ring_service(fd, &req, &req_fd)) break; } // the ring was drained, a request that needs the socket (or EOF) is next
    else { spin_for_request(fd); if (recv_request(fd, &req, &req_fd)) break; }
    resp = (response_t){0};
    if (req_fd >= 0 && req.cmd != CMD_MAP_FD && req.cmd != CMD_RING_SETUP) { close(req_fd); req_fd = -1; }

    switch (req.cmd) {
    case CMD_MAP_BAR:
      resp.status = map_bar(req.bar, &resp) ? 1 : 0;
      break;

    case CMD_MAP_SYSMEM_FD: {
      int shm_fd = -1;
      resp.status = map_sysmem_fd(req.arg0, (int)req.arg1, &resp, &shm_fd) ? 1 : 0;
      send_response(fd, &resp, shm_fd);
      continue;
    }

    case CMD_UNMAP_SYSMEM:
      unmap_sysmem(req.arg0, &resp);
      break;

    case CMD_MAP_FD: {
      uint64_t tab[MAX_SEGMENTS * 2 + 1];
      uint32_t nseg = 0;
      resp.status = map_fd(req_fd, req.arg0, req.arg1, &resp, tab, &nseg) ? 1 : 0;
      if (req_fd >= 0) close(req_fd); // the mapping keeps the object, the client keeps its own descriptor
      if (resp.status) { send_response_data(fd, &resp, NULL, 0); continue; }
      if (send_response_data(fd, &resp, tab, 8 + nseg * 16)) goto disconnected; // nseg, then the (address, length) pairs
      continue;
    }

    case CMD_RESET_LINK:
      reset_link(&req, &resp);
      send_response(fd, &resp, -1);
      end_link_reset();
      continue;

    case CMD_MMIO_READ: {
      if (validate_bar(req.bar, req.arg0, req.arg1)) { resp.status = 1; break; }
      resp.resp0 = req.arg1;
      if (!req.arg1) { if (send_response(fd, &resp, -1)) goto disconnected; continue; }
      for (uint64_t off = 0; off < req.arg1; ) {
        size_t n = req.arg1 - off < IO_CHUNK ? (size_t)(req.arg1 - off) : IO_CHUNK;
        mmio_copy(g_bulk_buf, (void*)(g_bars[req.bar].addr + req.arg0 + off), n);
        if (off ? send_all(fd, g_bulk_buf, n) : send_response_data(fd, &resp, g_bulk_buf, n)) goto disconnected;
        off += n;
      }
      continue;
    }

    case CMD_FEATURES:
      resp.resp0 = g_reg_id;
      resp.resp1 = (uint64_t)PROTO_VERSION << 32 | FEAT_FEATURES | FEAT_QOS_SPIN | FEAT_RING | (dext_has_wc() ? FEAT_WC_BAR0 : 0);
      break;

    case CMD_RING_SETUP:
      resp.status = ring_setup(req.arg0, req_fd, &resp) ? 1 : 0;
      req_fd = -1; // ring_setup closed it
      break;

    case CMD_RING_KICK: // a wake-up that outlived its sleep: no answer
      continue;

    case CMD_MMIO_WRITE: {
      if (req.arg1 > BULK_BUF_SIZE) goto disconnected; // cannot buffer or frame the rest of the stream
      int write = !validate_bar(req.bar, req.arg0, req.arg1);
      for (uint64_t off = 0; off < req.arg1; ) {
        size_t n = req.arg1 - off < IO_CHUNK ? (size_t)(req.arg1 - off) : IO_CHUNK;
        if (recvall(fd, g_bulk_buf, n)) goto disconnected;
        if (write) mmio_copy((void*)(g_bars[req.bar].addr + req.arg0 + off), g_bulk_buf, n);
        off += n;
      }
      continue;
    }

    default:
      if (!simple_cmd(&req, &resp)) resp.status = 1;
    }
    send_response(fd, &resp, -1);
  }

disconnected:
  printf("client disconnected\n");
  cleanup();
}

int run_server(const char *sock_path) {
  int server_fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (server_fd < 0) { perror("socket"); return 1; }

  struct sockaddr_un addr = {.sun_family = AF_UNIX};
  strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1);
  unlink(sock_path);

  if (bind(server_fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) { perror("bind"); close(server_fd); return 1; }
  if (listen(server_fd, 1) < 0) { perror("listen"); close(server_fd); return 1; }
  printf("listening on %s\n", sock_path);
  pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0); // the thread that serves the client: a request is latency, not throughput
  const char *spin = getenv("TINYGPU_SPIN_US");
  g_spin_set = spin && *spin;
  g_spin_ns = g_spin_set ? strtoull(spin, NULL, 0) * 1000ull : 0;
  if (g_spin_ns) printf("spinning %llu us after each answer\n", (unsigned long long)(g_spin_ns / 1000));

  while (1) {
    int client_fd = accept(server_fd, NULL, NULL);
    if (client_fd < 0) { if (errno == EINTR) continue; perror("accept"); break; }
    if (g_client_active) { printf("rejected: client already connected\n"); close(client_fd); continue; }
    g_client_active = 1;
    handle_client(client_fd);
    g_client_active = 0;
    close(client_fd);
  }

  close(server_fd);
  unlink(sock_path);
  cleanup();
  return 0;
}
