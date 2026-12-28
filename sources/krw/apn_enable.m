#import "apn_enable.h"
#import "krw.h"

#import <sys/mman.h>
#import <sys/stat.h>
#import <fcntl.h>
#import <unistd.h>
#import <errno.h>
#import <string.h>
#import <stdarg.h>

#pragma mark - Kernel R/W helpers

static uint64_t gAPNSlide = 0;
static uint64_t gAPNProc = 0;
static int gAPNEscaped = 0;

// iPhone13,1 / 24A446 kernel static addresses
static const uint64_t kAPNAllprocStatic = 0xfffffff00ad34580ULL; // allproc

// iPhone13,1 / 24A446 struct field offsets (from lara-f2 signed profile)
#define APN_OFF_PROC_PROC_RO     0x18
#define APN_OFF_PROC_RO_UCRED    0x30
#define APN_OFF_UCRED_CR_LABEL   0x78
#define APN_OFF_LABEL_SANDBOX    0x10
#define APN_OFF_SANDBOX_EXT_SET  0x10
#define APN_OFF_EXT_DATA         0x40
#define APN_OFF_EXT_DATALEN      0x48
#define APN_OFF_TASK_MAP         0x28
#define APN_OFF_PROC_TASK_OFF    0x768 // sizeof(struct proc)

static void APNLog(void (^ _Nullable logger)(NSString *), NSString *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    NSString *line = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[apn] %@", line);
    if (logger) logger(line);
}

// 39-bit kernel VA normalization (lara profile: va_mask 0x7fffffffff,
// sign_bit 0x4000000000, sign_extend_mask 0xffffff8000000000).
static uint64_t APNNormalize(uint64_t raw)
{
    if (!raw) return 0;
    const uint64_t mask = 0x7FFFFFFFFFULL;
    const uint64_t sign = 0x4000000000ULL;
    const uint64_t ext  = 0xFFFFFF8000000000ULL;
    uint64_t v = raw & mask;
    if (v & sign) v |= ext;
    return v;
}

static BOOL APNIsKernelPtr(uint64_t v)
{
    uint64_t c = APNNormalize(v);
    return c >= 0xFFFFFF8000000000ULL && c < 0xFFFFFFFF00000000ULL;
}

static BOOL APNRead64(uint64_t addr, uint64_t *out)
{
    uint64_t v = 0;
    for (int i = 0; i < 3; i++) {
        if (krw_kreadbuf(addr, &v, 8) == KRWStatusOK) {
            if (out) *out = v;
            return YES;
        }
        usleep(2000);
    }
    return NO;
}

static uint64_t APNRead64Raw(uint64_t addr)
{
    uint64_t v = 0;
    APNRead64(addr, &v);
    return v;
}

static uint64_t APNReadPtr(uint64_t addr)
{
    return APNNormalize(APNRead64Raw(addr));
}

static BOOL APNRead32(uint64_t addr, uint32_t *out)
{
    uint32_t v = 0;
    if (krw_kreadbuf(addr, &v, 4) != KRWStatusOK) return NO;
    if (out) *out = v;
    return YES;
}

static BOOL APNWrite64(uint64_t addr, uint64_t v)
{
    return krw_kwritebuf(addr, &v, 8) == KRWStatusOK;
}

static uint32_t APNRead32Raw(uint64_t addr)
{
    uint32_t v = 0;
    APNRead32(addr, &v);
    return v;
}

#pragma mark - Process / task lookup

static uint64_t APNFindSelfProc(pid_t pid)
{
    uint64_t allproc = kAPNAllprocStatic + gAPNSlide;
    uint64_t cur = APNReadPtr(allproc);
    for (int i = 0; i < 4096 && APNIsKernelPtr(cur); i++) {
        uint32_t p = APNRead32Raw(cur + 0x60);
        if (p == (uint32_t)pid) return cur;
        uint64_t next = APNReadPtr(cur);
        if (!APNIsKernelPtr(next) || next == cur || next == allproc) break;
        cur = next;
    }
    return 0;
}

static uint64_t APNTaskForProc(uint64_t proc)
{
    if (!APNIsKernelPtr(proc)) return 0;
    uint64_t procRo = APNReadPtr(proc + APN_OFF_PROC_PROC_RO);
    if (APNIsKernelPtr(procRo)) {
        uint64_t task = APNReadPtr(procRo + 0x8);
        if (APNIsKernelPtr(task)) return task;
    }
    return APNReadPtr(proc + APN_OFF_PROC_TASK_OFF);
}

#pragma mark - Sandbox extension escape

int apn_sandbox_escape(void (^ _Nullable logger)(NSString *line))
{
    if (gAPNEscaped) return 0;

    KRWInfo info = krw_info();
    gAPNSlide = info.kernelSlide;
    if (!gAPNSlide) {
        APNLog(logger, @"kernel slide is zero; krw_init not ready");
        return -1;
    }

    uint64_t proc = APNFindSelfProc(getpid());
    if (!APNIsKernelPtr(proc)) {
        APNLog(logger, @"self proc not found in allproc (pid=%d)", getpid());
        return -1;
    }
    gAPNProc = proc;
    APNLog(logger, @"self proc=%#llx", proc);

    uint64_t proc_ro = APNReadPtr(proc + APN_OFF_PROC_PROC_RO);
    if (!APNIsKernelPtr(proc_ro)) {
        APNLog(logger, @"proc_ro invalid %#llx", proc_ro);
        return -1;
    }
    uint64_t ucred = APNReadPtr(proc_ro + APN_OFF_PROC_RO_UCRED);
    if (!APNIsKernelPtr(ucred)) {
        APNLog(logger, @"ucred invalid %#llx", ucred);
        return -1;
    }
    uint64_t label = APNReadPtr(ucred + APN_OFF_UCRED_CR_LABEL);
    uint64_t sandbox = APNIsKernelPtr(label) ?
        APNReadPtr(label + APN_OFF_LABEL_SANDBOX) : 0;
    uint64_t ext_set = APNIsKernelPtr(sandbox) ?
        APNReadPtr(sandbox + APN_OFF_SANDBOX_EXT_SET) : 0;
    APNLog(logger, @"proc_ro=%#llx ucred=%#llx label=%#llx sandbox=%#llx ext_set=%#llx",
           proc_ro, ucred, label, sandbox, ext_set);
    if (!APNIsKernelPtr(ext_set)) {
        APNLog(logger, @"ext_set invalid");
        return -1;
    }

    // Option B: take one class node from bucket 4 (read class) with a long
    // enough extension path buffer, restore it to read-write class and move it
    // into bucket 0, then point its path at "/".
    uint64_t prev = 0;
    uint64_t hdr = APNNormalize(APNRead64Raw(ext_set + 4 * 8));
    int guard = 0;
    while (APNIsKernelPtr(hdr) && guard++ < 64) {
        uint64_t ext = APNReadPtr(hdr + 0x08);
        if (APNIsKernelPtr(ext)) {
            uint64_t data = APNRead64Raw(ext + APN_OFF_EXT_DATA);
            uint64_t dl = APNRead64Raw(ext + APN_OFF_EXT_DATALEN);
            if (APNIsKernelPtr(data) && dl >= 0x41) break;
        }
        prev = hdr;
        hdr = APNReadPtr(hdr + 0x00);
    }
    if (!APNIsKernelPtr(hdr)) {
        APNLog(logger, @"no suitable class node in bucket 4");
        return -1;
    }

    uint64_t ext_raw = 0, data = 0, dl = 0;
    if (!APNRead64(hdr + 0x08, &ext_raw)) return -1;
    uint64_t ext = APNNormalize(ext_raw);
    if (!APNIsKernelPtr(ext)) return -1;
    if (!APNRead64(ext + APN_OFF_EXT_DATA, &data) || !APNIsKernelPtr(data)) {
        APNLog(logger, @"chosen ext data invalid %#llx", data);
        return -1;
    }
    if (!APNRead64(ext + APN_OFF_EXT_DATALEN, &dl) || dl < 0x41) {
        APNLog(logger, @"chosen ext len invalid %#llx (need >= 0x41)", dl);
        return -1;
    }
    uint64_t classPtr = data + 0x20;
    if (!APNIsKernelPtr(classPtr)) return -1;

    uint64_t oldClassPtr = APNRead64Raw(hdr + 0x10);
    if (!APNIsKernelPtr(oldClassPtr)) {
        APNLog(logger, @"old class ptr invalid %#llx", oldClassPtr);
        return -1;
    }
    APNLog(logger, @"chosen hdr=%#llx ext=%#llx data=%#llx len=%#llx oldClass=%#llx",
           hdr, ext, data, dl, oldClassPtr);

    const char *rw = "com.apple.app-sandbox.read-write";
    uint8_t cls[33];
    memset(cls, 0, sizeof(cls));
    memcpy(cls, rw, strlen(rw));
    for (int q = 0; q < 4; q++) {
        uint64_t v = 0;
        memcpy(&v, cls + q * 8, 8);
        if (!APNWrite64(classPtr + (uint64_t)q * 8, v)) {
            APNLog(logger, @"class string write failed q=%d", q);
            return -1;
        }
    }
    uint64_t tail = APNRead64Raw(classPtr + 32);
    tail &= ~0xFFULL;
    if (!APNWrite64(classPtr + 32, tail)) {
        APNLog(logger, @"class tail write failed");
        return -1;
    }

    if (!APNWrite64(hdr + 0x10, classPtr)) {
        APNLog(logger, @"hdr class ptr write failed; restoring");
        APNWrite64(hdr + 0x10, oldClassPtr);
        return -1;
    }
    if (APNRead64Raw(hdr + 0x10) != classPtr) {
        APNLog(logger, @"hdr class ptr verify failed; restoring");
        APNWrite64(hdr + 0x10, oldClassPtr);
        return -1;
    }

    uint64_t next = APNReadPtr(hdr + 0x00);
    if (prev) {
        if (!APNWrite64(prev + 0x00, next)) {
            APNLog(logger, @"bucket unlink write failed");
            return -1;
        }
    } else {
        if (!APNWrite64(ext_set + 4 * 8, next)) {
            APNLog(logger, @"bucket head write failed");
            return -1;
        }
    }
    uint64_t newhead = APNReadPtr(ext_set + 0 * 8);
    if (!APNWrite64(hdr + 0x00, newhead)) return -1;
    if (!APNWrite64(ext_set + 0 * 8, hdr)) return -1;

    uint8_t pbuf[8] = {'/', 0, 0, 0, 0, 0, 0, 0};
    if (krw_kwritebuf(data, pbuf, 8) != KRWStatusOK) return -1;
    if (!APNWrite64(ext + APN_OFF_EXT_DATALEN, 1)) return -1;

    // Verify with a real filesystem write outside the app container.
    NSString *probe = [NSString stringWithFormat:@"/var/mobile/.apn_probe_%d", getpid()];
    int fd = open(probe.fileSystemRepresentation,
                  O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        APNLog(logger, @"sandbox escape verify open failed errno=%d (%s)",
               errno, strerror(errno));
        return -1;
    }
    close(fd);
    unlink(probe.fileSystemRepresentation);
    gAPNEscaped = 1;
    APNLog(logger, @"sandbox escape ready (file write outside container verified)");
    return 0;
}

#pragma mark - Carrier plist patching

// Optional fallback used only when the direct write fails (read-only file):
// open O_RDONLY, mmap MAP_SHARED, patch our vm_map_entry prot to RW through
// kernel R/W, then memcpy into the mapping (the same trick lara's VFS uses).
static BOOL APNPatchEntryProt(uint64_t entry)
{
    uint32_t flags = 0;
    if (!APNRead32(entry + 0x38, &flags)) return NO;
    uint32_t nf = flags;
    nf = (nf & ~0x70u) | (3u << 4);
    nf = (nf & ~0xF00u) | (3u << 8);
    if (nf == flags) return YES;
    return krw_kwritebuf(entry + 0x38, &nf, 4) == KRWStatusOK;
}

static uint64_t APNFindMapEntry(uint64_t vmMap, uint64_t uaddr)
{
    for (int k = 0; k < 2; k++) {
        uint64_t entry = APNReadPtr(vmMap + (uint64_t)k * 8);
        for (int i = 0; i < 20000 && APNIsKernelPtr(entry); i++) {
            uint64_t start = APNRead64Raw(entry + 0x10);
            uint64_t end = APNRead64Raw(entry + 0x18);
            if (uaddr >= start && uaddr < end) return entry;
            uint64_t next = APNReadPtr(entry + 0x8);
            if (!APNIsKernelPtr(next) || next == entry) break;
            entry = next;
        }
    }
    return 0;
}

static BOOL APNWriteFileViaMapping(NSString *path, NSData *out,
                                   void (^ _Nullable logger)(NSString *))
{
    int fd = open(path.fileSystemRepresentation, O_RDONLY);
    if (fd < 0) {
        APNLog(logger, @"map fallback: open read failed errno=%d", errno);
        return NO;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 0) { close(fd); return NO; }
    size_t size = (size_t)st.st_size;
    if (out.length != size) {
        APNLog(logger, @"map fallback: plist length (%lu) != file size (%zu)",
               (unsigned long)out.length, size);
        close(fd);
        return NO;
    }
    void *map = mmap(NULL, size ? size : 1, PROT_READ, MAP_SHARED, fd, 0);
    if (map == MAP_FAILED) {
        APNLog(logger, @"map fallback: mmap failed errno=%d", errno);
        close(fd);
        return NO;
    }
    uint64_t task = APNTaskForProc(gAPNProc);
    uint64_t vmMap = task ? APNReadPtr(task + APN_OFF_TASK_MAP) : 0;
    uint64_t entry = APNIsKernelPtr(vmMap) ?
        APNFindMapEntry(vmMap, (uint64_t)map) : 0;
    BOOL ok = entry && APNPatchEntryProt(entry);
    if (ok) {
        APNLog(logger, @"map fallback: entry=%#llx vmMap=%#llx map=%p size=%zu prot patched",
               entry, vmMap, map, size);
        memcpy(map, out.bytes, out.length);
    } else {
        APNLog(logger, @"map fallback: vm_map entry not found (vmMap=%#llx map=%p entry=%#llx)",
               vmMap, map, entry);
    }
    munmap(map, size);
    close(fd);
    return ok;
}

static BOOL APNWriteAllToFD(int fd, NSData *data)
{
    const uint8_t *p = data.bytes;
    size_t left = data.length;
    while (left) {
        ssize_t n = write(fd, p, left);
        if (n <= 0) return NO;
        p += n;
        left -= (size_t)n;
    }
    return YES;
}

// Try: clear immutable flag, direct rewrite, then temp+rename in the same
// directory (rename only needs directory write permission, not file write).
static BOOL APNDirectWriteFile(NSString *path, NSData *data,
                               void (^ _Nullable logger)(NSString *))
{
    struct stat st;
    if (stat(path.fileSystemRepresentation, &st) == 0) {
        APNLog(logger, @"stat %@: size=%lld mode=%o uid=%u gid=%u flags=%#x",
               path.lastPathComponent, (long long)st.st_size, st.st_mode & 07777,
               st.st_uid, st.st_gid, st.st_flags);
    }
    errno = 0;
    int cr = chflags(path.fileSystemRepresentation, 0);
    if (cr != 0) {
        APNLog(logger, @"chflags 0 failed errno=%d (%s)", errno, strerror(errno));
    } else {
        APNLog(logger, @"chflags 0 ok (immutable cleared if set)");
    }
    errno = 0;
    int fd = open(path.fileSystemRepresentation, O_WRONLY | O_TRUNC);
    if (fd >= 0) {
        BOOL ok = APNWriteAllToFD(fd, data);
        int savedErrno = errno;
        close(fd);
        if (ok) { APNLog(logger, @"direct rewrite ok"); return YES; }
        APNLog(logger, @"direct rewrite write failed errno=%d (%s)",
               savedErrno, strerror(savedErrno));
    } else {
        APNLog(logger, @"direct open failed errno=%d (%s)", errno, strerror(errno));
    }

    NSString *dir = [path stringByDeletingLastPathComponent];
    NSString *tmp = [dir stringByAppendingPathComponent:
        [NSString stringWithFormat:@".apn_tmp_%d_%u", getpid(), arc4random()]];
    NSError *err = nil;
    if ([data writeToFile:tmp options:0 error:&err]) {
        if (rename(tmp.fileSystemRepresentation,
                   path.fileSystemRepresentation) == 0) {
            APNLog(logger, @"temp+rename rewrite ok");
            return YES;
        }
        APNLog(logger, @"rename failed errno=%d (%s)", errno, strerror(errno));
        unlink(tmp.fileSystemRepresentation);
    } else {
        APNLog(logger, @"temp write failed: %@", err.localizedDescription ?: @"?");
    }
    return NO;
}

// Pad a binary plist to an exact file size WITHOUT leaving garbage before the
// trailer (CoreFoundation rejects a binary plist whose trailer does not sit
// exactly at the end of offset table). Instead add one unreferenced dummy
// ASCII-string object before the offset table, append its offset-table entry,
// and update the trailer (numObjects + 1, offsetTableOffset + objSize).
static uint64_t APNReadBE(const uint8_t *p, size_t n)
{
    uint64_t v = 0;
    for (size_t i = 0; i < n; i++) v = (v << 8) | p[i];
    return v;
}

static void APNWriteBE(uint8_t *p, uint64_t v, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        p[n - 1 - i] = (uint8_t)(v >> (8 * i));
    }
}

static NSData *APNPadBinaryPlist(NSData *in, NSUInteger target)
{
    if (!in || in.length < 40 || in.length > target) return nil;
    if (in.length == target) return in;
    const uint8_t *b = in.bytes;
    const uint8_t *tr = b + in.length - 32;
    uint8_t offIntSize = tr[6], objRefSize = tr[7];
    if (offIntSize < 1 || offIntSize > 8 || objRefSize < 1 || objRefSize > 8)
        return nil;
    uint64_t numObjects = APNReadBE(tr + 8, 8);
    uint64_t offTableOff = APNReadBE(tr + 24, 8);
    if (offTableOff + numObjects * offIntSize + 32 != in.length) return nil;
    NSUInteger delta = target - in.length;
    if (delta < (NSUInteger)offIntSize + 1) return nil;
    NSUInteger objSize = delta - offIntSize;
    if (offIntSize < 8 &&
        (offTableOff + objSize) >= (1ULL << (8 * offIntSize))) return nil;

    NSMutableData *dummy = [NSMutableData dataWithLength:objSize];
    uint8_t *db = dummy.mutableBytes;
    BOOL built = NO;
    if (objSize <= 15) {
        // inline ASCII string: marker 0x50|count, then count bytes
        db[0] = (uint8_t)(0x50 | (objSize - 1));
        memset(db + 1, 'A', objSize - 1);
        built = YES;
    } else {
        static const int ks[4] = {1, 2, 4, 8};
        static const int marks[4] = {0, 1, 2, 3};
        for (int i = 0; i < 4 && !built; i++) {
            int k = ks[i];
            if (objSize < (NSUInteger)(2 + k)) continue;
            NSUInteger cnt = objSize - 2 - k;
            if (k < 8 && cnt >= (1ULL << (8 * k))) continue;
            db[0] = 0x5F;
            db[1] = (uint8_t)(0x10 | marks[i]);
            APNWriteBE(db + 2, cnt, k);
            memset(db + 2 + k, 'A', cnt);
            built = YES;
        }
    }
    if (!built) return nil;

    NSMutableData *out = [NSMutableData dataWithLength:target];
    if (!out) return nil;
    uint8_t *o = out.mutableBytes;
    memcpy(o, b, offTableOff);
    memcpy(o + offTableOff, db, objSize);
    memcpy(o + offTableOff + objSize, b + offTableOff,
           numObjects * offIntSize);
    APNWriteBE(o + offTableOff + objSize + numObjects * offIntSize,
               offTableOff, offIntSize);
    memcpy(o + target - 32, tr, 32);
    APNWriteBE(o + target - 32 + 8, numObjects + 1, 8);
    APNWriteBE(o + target - 32 + 24, offTableOff + objSize, 8);
    return out;
}

static NSData *APNPadXMLPlist(NSData *in, NSUInteger size)
{
    if (!in || in.length > size) return nil;
    if (in.length == size) return in;
    NSMutableData *out = [NSMutableData dataWithData:in];
    NSMutableData *pad = [NSMutableData dataWithLength:size - in.length];
    memset(pad.mutableBytes, ' ', pad.length);
    [out appendData:pad];
    return out;
}

static BOOL APNPatchPlistFile(NSString *path, void (^ _Nullable logger)(NSString *))
{
    NSFileManager *fm = NSFileManager.defaultManager;
    if (![fm fileExistsAtPath:path]) {
        APNLog(logger, @"skip (not found): %@", path);
        return NO;
    }
    NSError *err = nil;
    NSData *data = [NSData dataWithContentsOfFile:path options:0 error:&err];
    if (!data) {
        APNLog(logger, @"read failed %@: %@", path, err.localizedDescription ?: @"?");
        return NO;
    }
    @try {
        NSPropertyListFormat origFmt = 0;
        id obj = [NSPropertyListSerialization propertyListWithData:data
            options:NSPropertyListMutableContainersAndLeaves format:&origFmt error:&err];
        if (![obj isKindOfClass:NSDictionary.class]) {
            // A previous attempt may have written an invalid (padded) plist.
            // Fall back to the original copy dumped in Documents before any edit.
            NSString *docsDir = [NSSearchPathForDirectoriesInDomains(
                NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
            NSString *origPath = docsDir ? [docsDir stringByAppendingPathComponent:
                [@"orig_" stringByAppendingString:path.lastPathComponent]] : nil;
            NSData *origData = origPath ? [NSData dataWithContentsOfFile:origPath] : nil;
            NSPropertyListFormat origFmt2 = 0;
            id origObj = origData ? [NSPropertyListSerialization
                propertyListWithData:origData
                options:NSPropertyListMutableContainersAndLeaves
                format:&origFmt2 error:NULL] : nil;
            if ([origObj isKindOfClass:NSDictionary.class]) {
                APNLog(logger, @"%@: current plist unparseable, restoring from saved original (%@, %lu bytes)",
                       path.lastPathComponent, origPath.lastPathComponent,
                       (unsigned long)origData.length);
                data = origData;
                obj = origObj;
                origFmt = origFmt2;
            } else {
                APNLog(logger, @"not a plist dictionary and no saved original, skipped: %@",
                       path.lastPathComponent);
                return NO;
            }
        }
        NSMutableDictionary *dict = [obj isKindOfClass:NSMutableDictionary.class]
            ? obj : [obj mutableCopy];
        id oldEdge = dict[@"AllowEDGEEditing"];
        id oldAttach = dict[@"AllowAttachAPNEditing"];
        dict[@"AllowEDGEEditing"] = @YES;
        dict[@"AllowAttachAPNEditing"] = @YES;
        [dict removeObjectForKey:@"MyAccountURLTitle"];
        [dict removeObjectForKey:@"MyAccountURL"];
        [dict removeObjectForKey:@"CarrierBookmarks"];
        APNLog(logger, @"%@: before EDGE=%@ attach=%@ CarriersBookmarksPresent=%d",
               path.lastPathComponent, oldEdge, oldAttach,
               oldAttach != nil);

        // Serialize in the original format first (so the on-disk shape stays
        // the one CommCenter wrote), and keep the other format as a candidate
        // for the in-place mapping fallback when the direct write is denied.
        BOOL origXML = (origFmt == NSPropertyListXMLFormat_v1_0);
        NSPropertyListFormat fmtA = origXML ? NSPropertyListXMLFormat_v1_0
                                            : NSPropertyListBinaryFormat_v1_0;
        NSPropertyListFormat fmtB = origXML ? NSPropertyListBinaryFormat_v1_0
                                            : NSPropertyListXMLFormat_v1_0;
        NSData *outA = [NSPropertyListSerialization dataWithPropertyList:dict
            format:fmtA options:0 error:&err];
        NSData *outB = [NSPropertyListSerialization dataWithPropertyList:dict
            format:fmtB options:0 error:&err];
        APNLog(logger, @"%@: file=%lu fmt=%ld outA=%lu(%s) outB=%lu(%s)",
               path.lastPathComponent, (unsigned long)data.length, (long)origFmt,
               (unsigned long)outA.length, origXML ? "xml" : "bin",
               (unsigned long)outB.length, origXML ? "bin" : "xml");
        NSData *out = outA ?: outB;
        if (!out) {
            APNLog(logger, @"serialize failed %@", path);
            return NO;
        }

        // Debug dump into the app's Documents so the user can share it.
        NSString *docs = [NSSearchPathForDirectoriesInDomains(
            NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
        if (docs.length) {
            NSString *base = path.lastPathComponent;
            [data writeToFile:[docs stringByAppendingPathComponent:
                [@"orig_" stringByAppendingString:base]] atomically:NO];
            [outA writeToFile:[docs stringByAppendingPathComponent:
                [@"new_" stringByAppendingString:base]] atomically:NO];
        }

        BOOL wrote = APNDirectWriteFile(path, out, logger);
        if (!wrote) {
            // If the direct route is sandbox-denied, the in-place mapping route
            // needs a blob of at most the original size. Trim a few optional
            // display/eSIM fields from the dict until the binary serialization
            // fits, then pad to the exact original size and write through a
            // KRW-writable MAP_SHARED mapping.
            if (outA.length > data.length) {
                NSArray<NSString *> *optional = @[
                    @"RemoteCardProvisioningSettings",
                    @"PhoneNumberRegistrationGatewayAddress",
                    @"StatusBarImages",
                    @"StockSymboli",
                    @"CustomerServicePhoneNumber",
                    @"OTASoftwareUpdate",
                    @"CarrierBookmarks",
                ];
                NSMutableArray<NSString *> *removed = [NSMutableArray array];
                for (NSString *key in optional) {
                    if (outA.length <= data.length) break;
                    if (dict[key] == nil) continue;
                    [dict removeObjectForKey:key];
                    [removed addObject:key];
                    NSData *again = [NSPropertyListSerialization
                        dataWithPropertyList:dict
                        format:NSPropertyListBinaryFormat_v1_0
                        options:0 error:&err];
                    if (!again) break;
                    outA = again;
                }
                APNLog(logger, @"%@: trimmed keys=%@ now=%lu file=%lu",
                       path.lastPathComponent, removed,
                       (unsigned long)outA.length, (unsigned long)data.length);
            }
            NSData *padded = nil;
            if (outA.length <= data.length) {
                padded = APNPadBinaryPlist(outA, data.length);
            } else if (outB.length <= data.length) {
                padded = APNPadXMLPlist(outB, data.length);
            }
            if (!padded) {
                APNLog(logger, @"@%@: mapping fallback unavailable (bin=%lu xml=%lu file=%lu)",
                       path.lastPathComponent, (unsigned long)outA.length,
                       (unsigned long)outB.length, (unsigned long)data.length);
                return NO;
            }
            if (!APNWriteFileViaMapping(path, padded, logger)) {
                APNLog(logger, @"@%@: mapping fallback write failed", path.lastPathComponent);
                return NO;
            }
            wrote = YES;
        }
        NSData *back = [NSData dataWithContentsOfFile:path];
        NSPropertyListFormat backFmt = 0;
        id verify = back ? [NSPropertyListSerialization propertyListWithData:back
            options:0 format:&backFmt error:NULL] : nil;
        BOOL ok = [verify isKindOfClass:NSDictionary.class] &&
            [verify[@"AllowEDGEEditing"] boolValue] &&
            [verify[@"AllowAttachAPNEditing"] boolValue] &&
            verify[@"MyAccountURLTitle"] == nil;
        APNLog(logger, @"patched %@: EDGE %@->%@ attach %@->%@ verify=%d (back=%lu fmt=%ld)",
               path.lastPathComponent, oldEdge, dict[@"AllowEDGEEditing"],
               oldAttach, dict[@"AllowAttachAPNEditing"], ok,
               (unsigned long)back.length, (long)backFmt);
        return ok;
    } @catch (NSException *ex) {
        APNLog(logger, @"exception on %@: %@", path, ex.description);
        return NO;
    }
}

static void APNAddBundleCarrierPlists(NSMutableArray<NSString *> *paths,
                                      NSString *root)
{
    NSFileManager *fm = NSFileManager.defaultManager;
    NSArray<NSString *> *items = [fm contentsOfDirectoryAtPath:root error:NULL];
    for (NSString *name in items) {
        NSString *dir = [root stringByAppendingPathComponent:name];
        BOOL isDir = NO;
        if (![fm fileExistsAtPath:dir isDirectory:&isDir] || !isDir) continue;
        if (![name hasSuffix:@".bundle"]) continue;
        NSString *plist = [dir stringByAppendingPathComponent:@"carrier.plist"];
        if ([fm fileExistsAtPath:plist]) [paths addObject:plist];
    }
}

int apn_enable_run(void (^ _Nullable logger)(NSString *line))
{
    APNLog(logger, @"APN enabler start (pid=%d)", getpid());
    if (apn_sandbox_escape(logger) != 0) {
        APNLog(logger, @"sandbox escape failed");
        return -1;
    }

    NSMutableArray<NSString *> *paths = [NSMutableArray arrayWithArray:@[
        @"/var/mobile/Library/Carrier Bundles/Library/Preferences/com.apple.carrier_1.plist",
        @"/var/mobile/Library/Carrier Bundles/Library/Preferences/com.apple.carrier_2.plist",
        @"/var/mobile/Library/Carrier Bundles/Library/Preferences/com.apple.carrier.plist",
        @"/var/mobile/Library/Carrier Bundles/Library/Preferences/com.apple.carrier.default.plist",
        @"/var/mobile/Library/Preferences/com.apple.carrier_1.plist",
        @"/var/mobile/Library/Preferences/com.apple.carrier_2.plist",
        @"/var/mobile/Library/Preferences/com.apple.carrier.plist",
    ]];
    APNAddBundleCarrierPlists(paths,
        @"/var/mobile/Library/Carrier Bundles/iPhone");
    APNAddBundleCarrierPlists(paths,
        @"/var/mobile/Library/Carrier Bundles/Overlay");

    int patched = 0;
    int skipped = 0;
    for (NSString *path in paths) {
        BOOL exists = [NSFileManager.defaultManager fileExistsAtPath:path];
        if (!exists) { skipped++; continue; }
        if (APNPatchPlistFile(path, logger)) patched++;
    }
    APNLog(logger, @"APN enabler done: patched=%d candidates=%lu",
           patched, (unsigned long)paths.count);
    return patched > 0 ? 0 : -1;
}
