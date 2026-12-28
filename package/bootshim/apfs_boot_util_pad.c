// SPDX-License-Identifier: MIT
// OPD2404 local fix: owner replacement of apfs.fs/Contents/Resources/apfs_boot_util.
//
// Keeps the mount-phase stub from upstream UniXNU and, before opendirectoryd
// starts, removes an orphaned secureaccesstoken.plist when no local user has an
// active SecureToken/OTI authority. This lets opendirectoryd recreate the first
// unlock record after the board enables /defaults/no-effaceable-storage, which
// lets apfs.kext wrap the container keybag with its built-in dummy key instead
// of failing APFSVolumeSetUnlockRecord with EILSEQ. Unlike upstream's current
// shim, this file intentionally does NOT append ;DisabledTags;SecureToken to
// accounts: this board's software AKS supports SecureToken.
#include <CoreFoundation/CoreFoundation.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define DEFAULT_DSLOCAL_DIR "/System/Volumes/Data/private/var/db/dslocal/nodes/Default"
#define MAX_PLIST_BYTES (4u * 1024u * 1024u)

static bool has_suffix(const char *s, const char *suffix)
{
    size_t slen = strlen(s), suflen = strlen(suffix);
    return slen >= suflen && strcmp(s + slen - suflen, suffix) == 0;
}

static bool read_file_all(const char *path, uint8_t **out_buf, size_t *out_len)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0)
        return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        (uint64_t)st.st_size > MAX_PLIST_BYTES) {
        close(fd);
        return false;
    }
    size_t total = (size_t)st.st_size;
    uint8_t *buf = malloc(total);
    if (!buf) {
        close(fd);
        return false;
    }
    size_t got = 0;
    while (got < total) {
        ssize_t n = read(fd, buf + got, total - got);
        if (n <= 0) {
            if (n < 0 && errno == EINTR)
                continue;
            free(buf);
            close(fd);
            return false;
        }
        got += (size_t)n;
    }
    close(fd);
    *out_buf = buf;
    *out_len = total;
    return true;
}

static bool parse_uid(CFDictionaryRef dict, long *out_uid)
{
    CFTypeRef uid_val = CFDictionaryGetValue(dict, CFSTR("uid"));
    if (!uid_val || CFGetTypeID(uid_val) != CFArrayGetTypeID())
        return false;
    CFArrayRef arr = (CFArrayRef)uid_val;
    if (CFArrayGetCount(arr) < 1)
        return false;
    CFTypeRef first = CFArrayGetValueAtIndex(arr, 0);
    if (!first || CFGetTypeID(first) != CFStringGetTypeID())
        return false;
    char buf[32];
    if (!CFStringGetCString((CFStringRef)first, buf, sizeof(buf), kCFStringEncodingUTF8))
        return false;
    char *end = NULL;
    errno = 0;
    long uid = strtol(buf, &end, 10);
    if (errno != 0 || !end || end == buf || *end != '\0')
        return false;
    *out_uid = uid;
    return true;
}

static bool user_has_active_token(const char *path)
{
    uint8_t *raw = NULL;
    size_t raw_len = 0;
    if (!read_file_all(path, &raw, &raw_len))
        return false;

    CFDataRef data = CFDataCreateWithBytesNoCopy(kCFAllocatorDefault, raw, (CFIndex)raw_len,
                                                 kCFAllocatorNull);
    if (!data) {
        free(raw);
        return false;
    }
    CFPropertyListRef plist = CFPropertyListCreateWithData(kCFAllocatorDefault, data,
                                                           kCFPropertyListImmutable, NULL, NULL);
    CFRelease(data);
    free(raw);
    if (!plist)
        return false;
    if (CFGetTypeID(plist) != CFDictionaryGetTypeID()) {
        CFRelease(plist);
        return false;
    }

    CFDictionaryRef dict = (CFDictionaryRef)plist;
    long uid = -1;
    if (!parse_uid(dict, &uid) || uid < 500) {
        CFRelease(plist);
        return false;
    }
    CFTypeRef auth_val = CFDictionaryGetValue(dict, CFSTR("authentication_authority"));
    if (!auth_val || CFGetTypeID(auth_val) != CFArrayGetTypeID()) {
        CFRelease(plist);
        return false;
    }
    CFArrayRef auth = (CFArrayRef)auth_val;
    bool active = false;
    for (CFIndex i = 0; i < CFArrayGetCount(auth); ++i) {
        CFTypeRef item = CFArrayGetValueAtIndex(auth, i);
        if (!item || CFGetTypeID(item) != CFStringGetTypeID())
            continue;
        char buf[512];
        if (!CFStringGetCString((CFStringRef)item, buf, sizeof(buf), kCFStringEncodingUTF8))
            continue;
        if (strncmp(buf, ";SecureToken;", 13) == 0 || strncmp(buf, ";OTI;", 5) == 0) {
            active = true;
            break;
        }
    }
    CFRelease(plist);
    return active;
}

static void purge_orphaned_access_token(const char *dslocal_dir)
{
    char users_dir[PATH_MAX];
    int n = snprintf(users_dir, sizeof(users_dir), "%s/users", dslocal_dir);
    if (n < 0 || (size_t)n >= sizeof(users_dir))
        return;
    DIR *d = opendir(users_dir);
    if (!d)
        return;

    bool any_active = false;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        const char *name = ent->d_name;
        if (name[0] == '.' || name[0] == '_' || !has_suffix(name, ".plist"))
            continue;
        char path[PATH_MAX];
        int pn = snprintf(path, sizeof(path), "%s/%s", users_dir, name);
        if (pn < 0 || (size_t)pn >= sizeof(path))
            continue;
        if (user_has_active_token(path)) {
            any_active = true;
            break;
        }
    }
    closedir(d);
    if (any_active)
        return;

    char token_path[PATH_MAX];
    int tn = snprintf(token_path, sizeof(token_path), "%s/secureaccesstoken.plist",
                      dslocal_dir);
    if (tn > 0 && (size_t)tn < sizeof(token_path)) {
        if (unlink(token_path) == 0)
            fprintf(stderr, "apfs_boot_util (pad): removed orphaned secureaccesstoken.plist\n");
    }
}

int main(int argc, char **argv)
{
    const char *dslocal_dir = DEFAULT_DSLOCAL_DIR;
#ifdef OPD2404_BOOTSHIM_TEST
    const char *override = getenv("OPD2404_TEST_DSLOCAL_DIR");
    if (override && override[0])
        dslocal_dir = override;
#endif
    purge_orphaned_access_token(dslocal_dir);
    fprintf(stderr, "apfs_boot_util (pad): phase %s: Data is mounted by the kernel; the "
                    "read-only root container has no other role volumes\n",
            argc > 1 ? argv[1] : "?");
    return 0;
}
