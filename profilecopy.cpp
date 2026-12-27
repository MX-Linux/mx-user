#include "profilecopy.h"

#include <QFile>
#include <QScopeGuard>
#include <QTemporaryFile>
#include <QUuid>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <dirent.h>
#include <fcntl.h>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <system_error>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace
{
using Name = std::string;

[[noreturn]] void fail(const Name &path, int error = errno)
{
    throw std::system_error(error, std::generic_category(), path);
}

enum class Warning { Metadata, SourceChanged, SkippedEntry };

// A live profile can change or contain an unreadable mount.
class SourceError : public std::runtime_error
{
public:
    explicit SourceError(const Name &message, Warning kind = Warning::SkippedEntry)
        : std::runtime_error(message), kind(kind) {}
    Warning kind;
};

// Only a lookup of a listed child name can establish that it vanished or
// changed type. Errors reading an already-open handle remain read failures.
int checkSourceLookup(int result, const Name &path, bool reopeningDirectory = false)
{
    if (result < 0) {
        const int error = errno;
        const bool changed = error == ENOENT || error == ENOTDIR || (reopeningDirectory && error == ELOOP);
        const auto kind = changed ? Warning::SourceChanged : Warning::SkippedEntry;
        throw SourceError(std::system_error(error, std::generic_category(), path).what(), kind);
    }
    return result;
}

class DestinationEntryError : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

// Use only for operations on a single destination name. In particular, an
// EINVAL from an overlap check or an error setting required ownership is fatal.
[[noreturn]] void failDestinationEntry(const Name &path, int error = errno)
{
    if (error == EINVAL || error == ENAMETOOLONG || error == EACCES || error == EPERM
        || error == EEXIST || error == ENOTEMPTY) {
        throw DestinationEntryError(std::system_error(error, std::generic_category(), path).what());
    }
    fail(path, error);
}

template<typename F>
auto readSource(F read)
{
    try {
        return read();
    } catch (const std::system_error &error) {
        throw SourceError(error.what());
    }
}

class Fd
{
public:
    Fd(int fd, const Name &path) : value(fd)
    {
        if (value < 0) {
            fail(path);
        }
    }
    ~Fd() { close(value); }
    Fd(const Fd &) = delete;
    Fd &operator=(const Fd &) = delete;
    int get() const { return value; }

    void reset(int fd, const Name &path)
    {
        if (fd < 0) {
            fail(path);
        }
        close(value);
        value = fd;
    }

private:
    int value;
};

constexpr int directoryFlags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;

Fd openDestinationChild(int dir, const Name &name, int flags, const Name &path)
{
    const int fd = openat(dir, name.c_str(), flags);
    if (fd < 0) {
        failDestinationEntry(path);
    }
    return Fd(fd, path);
}

// Policy validation returns canonical paths. Walk from / one directory handle
// at a time, refusing symlinks even if an entry changed since validation.
void openRoot(Fd &dir, const QString &path, bool createLeaf)
{
    if (!path.startsWith('/')) {
        fail(path.toStdString(), EINVAL);
    }
    auto parts = QFile::encodeName(path).split('/');
    parts.removeAll(QByteArray());
    for (qsizetype i = 0; i < parts.size(); ++i) {
        const auto &name = parts.at(i);
        if (name == "." || name == "..") {
            fail(path.toStdString(), EINVAL);
        }
        int next = openat(dir.get(), name.constData(), directoryFlags);
        if (next < 0 && errno == ENOENT && createLeaf && i == parts.size() - 1) {
            if (mkdirat(dir.get(), name.constData(), 0700) < 0 && errno != EEXIST) {
                fail(path.toStdString());
            }
            next = openat(dir.get(), name.constData(), directoryFlags);
        }
        dir.reset(next, path.toStdString());
    }
}

struct stat info(int fd, const Name &path)
{
    struct stat st {};
    if (fstat(fd, &st) < 0) {
        fail(path);
    }
    return st;
}

std::vector<Name> names(int dir, const Name &path)
{
    const int fd = openat(dir, ".", directoryFlags);
    if (fd < 0) {
        fail(path);
    }
    DIR *raw = fdopendir(fd);
    if (!raw) {
        const int error = errno;
        close(fd);
        fail(path, error);
    }
    const std::unique_ptr<DIR, int (*)(DIR *)> stream(raw, closedir);
    std::vector<Name> result;
    for (;;) {
        errno = 0;
        const dirent *entry = readdir(stream.get());
        if (!entry) {
            if (errno) {
                fail(path);
            }
            return result;
        }
        Name name(entry->d_name);
        if (name != "." && name != "..") {
            result.push_back(std::move(name));
        }
    }
}

using Inode = std::pair<dev_t, ino_t>;
Inode inode(const struct stat &st)
{
    return {st.st_dev, st.st_ino};
}

struct FileAttributes
{
    mode_t mode;
    uid_t uid;
    gid_t gid;
    timespec mtime;
};

FileAttributes attributes(const struct stat &st)
{
    return {st.st_mode, st.st_uid, st.st_gid, st.st_mtim};
}

struct Entry
{
    Inode id {};
    dev_t rdev {};
    FileAttributes attrs {};
    bool readable = true;
    bool scanComplete = true;
    bool pruneUnlisted = true;
    using Children = std::map<Name, Entry>;
    std::unique_ptr<Children> children; // allocated only for scanned directories

    void remember(const struct stat &st)
    {
        id = inode(st);
        rdev = st.st_rdev;
        attrs = attributes(st);
    }
};

Name procFd(int fd)
{
    return "/proc/self/fd/" + std::to_string(fd);
}

Name linkTarget(int fd, const Name &path)
{
    Name target(256, '\0');
    for (;;) {
        const ssize_t len = readlinkat(fd, "", target.data(), target.size());
        if (len < 0) {
            fail(path);
        }
        if (static_cast<size_t>(len) < target.size()) {
            target.resize(len);
            return target;
        }
        target.resize(target.size() * 2);
    }
}

class Transfer
{
public:
    explicit Transfer(std::optional<CopyOwner> owner) : owner(owner) {}

    void scan(int dir, Entry &entry, const Name &path)
    {
        const auto id = entry.id;
        sourceDirs.insert(id);
        if (!scanning.insert(id).second) {
            fail("Repeated source directory " + path, ELOOP);
        }
        const auto leave = qScopeGuard([&] { scanning.erase(id); });
        const auto before = warnings;
        entry.children = std::make_unique<Entry::Children>();
        for (const Name &name : names(dir, path)) {
            const Name childPath = path + "/" + name;
            Entry &child = (*entry.children)[name];
            try {
                struct stat st {};
                checkSourceLookup(fstatat(dir, name.c_str(), &st, AT_SYMLINK_NOFOLLOW), childPath);
                child.remember(st);
                if (S_ISDIR(st.st_mode)) {
                    Fd childDir(checkSourceLookup(openat(dir, name.c_str(), directoryFlags), childPath, true), childPath);
                    readSource([&] {
                        verifyIdentity(info(childDir.get(), childPath), child, childPath);
                        scan(childDir.get(), child, childPath);
                    });
                } else if (S_ISREG(st.st_mode)) {
                    total += st.st_size;
                }
            } catch (const SourceError &error) {
                child.readable = false;
                warn(error.what(), error.kind);
            }
        }
        entry.scanComplete = warnings == before;
    }

    void copy(int from, int to, Entry &entry, const Name &path, bool sync)
    {
        checkDestination(to, path);
        for (auto &[name, child] : *entry.children) {
            const Name childPath = path + "/" + name;
            if (!child.readable) {
                continue;
            }
            try {
                copyEntry(from, to, name, child, childPath, sync);
            } catch (const SourceError &error) {
                child.readable = false;
                warn(error.what(), error.kind);
            } catch (const DestinationEntryError &error) {
                child.readable = false;
                // The target may normalize names differently (e.g. on FAT).
                // Preserve unrecognized siblings here, but sync other copied directories.
                entry.pruneUnlisted = false;
                warn(error.what());
            }
        }
        setAttributes(to, entry.attrs, path);
    }

    ProfileCopyResult finish() const
    {
        if (warnings == 0) {
            std::puts("100%");
            return ProfileCopyResult::Complete;
        }
        std::fprintf(stderr, "%zu transfer warning(s). %s\n", warnings, lastWarning.c_str());
        if (mostSevere == Warning::SkippedEntry) {
            return ProfileCopyResult::Failed;
        }
        return mostSevere == Warning::SourceChanged ? ProfileCopyResult::SourceChanged : ProfileCopyResult::MetadataWarning;
    }

    // A listed name protects its destination even when the file could not be
    // copied. Only descend into directories that were scanned and copied.
    void prune(int dir, const Entry &entry, const Name &path)
    {
        checkDestination(dir, path);
        std::map<Name, const Entry *> matches;
        for (const auto &name : names(dir, path)) {
            const auto it = entry.children->find(name);
            matches.emplace(name, it == entry.children->end() ? nullptr : &it->second);
        }

        // A case-preserving filesystem can return "photos" for a lookup of
        // "Photos". Resolve missing spellings before deleting or descending.
        // Exact names keep ordinary hard links distinct.
        std::map<Inode, Name> byIdentity;
        for (const auto &[name, child] : *entry.children) {
            if (matches.contains(name)) {
                continue;
            }
            struct stat st {};
            if (fstatat(dir, name.c_str(), &st, AT_SYMLINK_NOFOLLOW) < 0) {
                // Skipped entries (e.g. unsupported symlinks on FAT) may
                // have no destination at all.
                if (errno == ENOENT || (!child.readable && !entry.pruneUnlisted)) {
                    continue;
                }
                fail(path + "/" + name);
            }
            if (byIdentity.empty()) {
                for (const auto &[listed, match] : matches) {
                    struct stat dest {};
                    if (fstatat(dir, listed.c_str(), &dest, AT_SYMLINK_NOFOLLOW) < 0) {
                        fail(path + "/" + listed);
                    }
                    auto [it, unique] = byIdentity.emplace(inode(dest), listed);
                    if (!unique) {
                        it->second.clear();
                    }
                }
            }
            const auto alias = byIdentity.find(inode(st));
            if (alias == byIdentity.end() || alias->second.empty() || matches.at(alias->second)) {
                // An unstable identity or a name collision makes pruning unsafe.
                warn("Ambiguous destination name: " + path + "/" + name);
                return;
            }
            matches.at(alias->second) = &child;
        }

        for (const auto &[name, match] : matches) {
            const Name childPath = path + "/" + name;
            if (!match) {
                if (entry.pruneUnlisted) {
                    removeEntry(dir, name, childPath);
                }
            } else if (match->readable && match->children) {
                Fd child(openat(dir, name.c_str(), directoryFlags), childPath);
                prune(child.get(), *match, childPath);
            }
        }
        setAttributes(dir, entry.attrs, path);
    }

private:
    std::optional<CopyOwner> owner;
    std::set<Inode> sourceDirs;
    std::set<Inode> scanning;
    std::set<Inode> removing;
    Warning mostSevere = Warning::Metadata;
    size_t warnings = 0;
    size_t contentWarnings = 0;
    Name lastWarning;

    void warn(const Name &message, Warning kind = Warning::SkippedEntry)
    {
        ++warnings;
        if (kind != Warning::Metadata) {
            ++contentWarnings;
        }
        if (kind >= mostSevere) {
            mostSevere = kind;
            lastWarning = message;
        }
        std::fprintf(stderr, "%s\n", message.c_str());
    }

    // FAT and similar browsed media may store file contents but lack POSIX
    // ownership, modes or special entries. Report partial success to the GUI.
    void metadataFailure(const Name &path, Warning kind = Warning::Metadata)
    {
        const int error = errno;
        if (!owner && (error == EPERM || error == EACCES || error == EOPNOTSUPP || error == ENOSYS || error == EINVAL)) {
            warn(std::system_error(error, std::generic_category(), path).what(), kind);
        } else {
            fail(path, error);
        }
    }

    long double total = 0;
    long double copied = 0;
    int lastPercent = -1;

    void progress(off_t bytes)
    {
        copied += bytes;
        const int percent = total > 0 ? static_cast<int>(std::min(99.L, copied * 100 / total)) : 0;
        if (lastPercent != percent) {
            std::printf("%d%%\n", percent);
            std::fflush(stdout);
            lastPercent = percent;
        }
    }

    static void verifyIdentity(const struct stat &current, const Entry &entry, const Name &path)
    {
        if (inode(current) != entry.id || (current.st_mode & S_IFMT) != (entry.attrs.mode & S_IFMT)) {
            throw SourceError("Source changed during copy: " + path, Warning::SourceChanged);
        }
    }

    void checkDestination(int dir, const Name &path) const
    {
        if (sourceDirs.contains(inode(info(dir, path)))) {
            fail("Source and destination overlap at " + path, EINVAL);
        }
    }

    void copyEntry(int from, int to, const Name &name, Entry &child, const Name &childPath, bool sync)
    {
        Fd source(checkSourceLookup(openat(from, name.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC), childPath), childPath);
        const auto opened = readSource([&] { return info(source.get(), childPath); });
        // A regular file may have been atomically saved since the scan. Use the
        // pinned file's current size, mtime and ctime through its entire copy.
        if (!S_ISREG(child.attrs.mode) || !S_ISREG(opened.st_mode)) {
            verifyIdentity(opened, child, childPath);
        }
        struct stat dest {};
        const bool exists = fstatat(to, name.c_str(), &dest, AT_SYMLINK_NOFOLLOW) == 0;
        if (!exists && errno != ENOENT) {
            failDestinationEntry(childPath);
        }
        if (S_ISDIR(child.attrs.mode)) {
            if (exists && !S_ISDIR(dest.st_mode)) {
                replaceWithDirectory(source.get(), to, name, child, childPath, sync);
                return;
            }
            if (!exists && mkdirat(to, name.c_str(), 0700) < 0) {
                failDestinationEntry(childPath);
            }
            Fd childDest = openDestinationChild(to, name, directoryFlags, childPath);
            copy(source.get(), childDest.get(), child, childPath, sync);
        } else if (S_ISREG(child.attrs.mode)) {
            const bool current = exists && S_ISREG(dest.st_mode) && dest.st_size == opened.st_size
                && dest.st_mtim.tv_sec == opened.st_mtim.tv_sec && dest.st_mtim.tv_nsec == opened.st_mtim.tv_nsec;
            if (current && sameAttributes(dest, attributes(opened))) {
                progress(opened.st_size);
            } else {
                copyFile(source.get(), to, name, opened, childPath, sync);
            }
        } else {
            const bool sameSpecial = exists && (dest.st_mode & S_IFMT) == (child.attrs.mode & S_IFMT)
                && dest.st_rdev == child.rdev && sameAttributes(dest, child.attrs)
                && dest.st_mtim.tv_sec == child.attrs.mtime.tv_sec && dest.st_mtim.tv_nsec == child.attrs.mtime.tv_nsec;
            if (sameSpecial) {
                if (!S_ISLNK(dest.st_mode)) {
                    return;
                }
                Fd existing = openDestinationChild(to, name, O_PATH | O_NOFOLLOW | O_CLOEXEC, childPath);
                const auto target = readSource([&] { return linkTarget(source.get(), childPath); });
                if (linkTarget(existing.get(), childPath) == target) {
                    return;
                }
            }
            copySpecial(source.get(), to, name, child, childPath, sync);
        }
    }

    void replaceWithDirectory(int source, int dest, const Name &name, Entry &child, const Name &path, bool sync)
    {
        // copy() skips entries that failed during scan without warning again.
        if (!child.scanComplete) {
            throw DestinationEntryError("Incomplete source directory: " + path);
        }
        // Keep the original in place until the entire replacement is ready.
        const Name temp = ".mx-user-" + QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString();
        if (mkdirat(dest, temp.c_str(), 0700) < 0) {
            failDestinationEntry(path);
        }
        try {
            Fd stage = openDestinationChild(dest, temp, directoryFlags, path);
            const auto before = contentWarnings;
            copy(source, stage.get(), child, path, sync);
            if (contentWarnings != before) {
                throw DestinationEntryError("Incomplete replacement directory: " + path);
            }
            // Filesystems without atomic exchange must keep the original too.
            if (renameat2(dest, temp.c_str(), dest, name.c_str(), RENAME_EXCHANGE) < 0) {
                failDestinationEntry(path);
            }
        } catch (...) {
            removeEntry(dest, temp, path);
            throw;
        }
        if (unlinkat(dest, temp.c_str(), 0) < 0) {
            fail(path);
        }
    }

    static mode_t profileMode(mode_t mode)
    {
        // Profile data may come from a user-controlled filesystem. Never
        // install a set-user-ID or set-group-ID executable from its metadata.
        return mode & (S_ISDIR(mode) ? 07777 : 01777);
    }

    bool sameAttributes(const struct stat &dest, const FileAttributes &src) const
    {
        return dest.st_uid == (owner ? owner->uid : src.uid) && dest.st_gid == (owner ? owner->gid : src.gid)
            && (dest.st_mode & 07777) == profileMode(src.mode);
    }

    void setAttributes(int fd, const FileAttributes &src, const Name &path)
    {
        const auto dest = info(fd, path);
        const uid_t uid = owner ? owner->uid : src.uid;
        const gid_t gid = owner ? owner->gid : src.gid;
        const bool chownNeeded = dest.st_uid != uid || dest.st_gid != gid;
        if (chownNeeded && fchown(fd, uid, gid) < 0) {
            metadataFailure(path);
        }
        if ((chownNeeded || (dest.st_mode & 07777) != profileMode(src.mode)) && fchmod(fd, profileMode(src.mode)) < 0) {
            metadataFailure(path);
        }
        const timespec times[] {{0, UTIME_OMIT}, src.mtime};
        if (futimens(fd, times) < 0) {
            metadataFailure(path);
        }
    }

    void removeEntry(int parent, const Name &name, const Name &path)
    {
        // unlink never follows the final entry. Only descend after the kernel
        // has opened it as a directory without following a symlink.
        if (unlinkat(parent, name.c_str(), 0) == 0 || errno == ENOENT) {
            return;
        }
        Fd dir(openat(parent, name.c_str(), directoryFlags), path);
        checkDestination(dir.get(), path);
        const auto id = inode(info(dir.get(), path));
        if (!removing.insert(id).second) {
            fail(path, ELOOP);
        }
        for (const auto &child : names(dir.get(), path)) {
            removeEntry(dir.get(), child, path + "/" + child);
        }
        removing.erase(id);
        if (unlinkat(parent, name.c_str(), AT_REMOVEDIR) < 0) {
            fail(path);
        }
    }

    void install(int staging, const Name &temp, int dest, const Name &name, const Name &path, bool sync)
    {
        if (renameat(staging, temp.c_str(), dest, name.c_str()) == 0) {
            return;
        }
        if (errno != EISDIR && errno != ENOTEMPTY) {
            failDestinationEntry(path);
        }
        if (sync) {
            removeEntry(dest, name, path);
        } else if (unlinkat(dest, name.c_str(), AT_REMOVEDIR) < 0) {
            failDestinationEntry(path); // A copy-only transfer preserves a nonempty directory.
        }
        if (renameat(staging, temp.c_str(), dest, name.c_str()) < 0) {
            // The old directory has already been removed. Stop if replacement fails.
            fail(path);
        }
    }

    void copyFile(int source, int dest, const Name &name, const struct stat &st,
                  const Name &path, bool sync)
    {
        // Reopen only the already verified regular inode for reading. A name
        // change cannot turn this open into a device, FIFO or symlink traversal.
        Fd in = readSource([&] { return Fd(open(procFd(source).c_str(), O_RDONLY | O_CLOEXEC), path); });
        QTemporaryFile file(QString::fromLatin1(procFd(dest)) + "/.mx-user-XXXXXX");
        if (!file.open()) {
            failDestinationEntry(path, file.error() == QFileDevice::PermissionsError ? EACCES : EIO);
        }
        std::array<char, 128 * 1024> buffer;
        off_t remaining = st.st_size;
        while (remaining > 0) {
            ssize_t n = read(in.get(), buffer.data(), std::min<off_t>(remaining, buffer.size()));
            if (n < 0 && errno == EINTR) {
                continue;
            }
            if (n < 0) {
                throw SourceError(std::system_error(errno, std::generic_category(), path).what());
            }
            if (n == 0) {
                throw SourceError("Source changed during copy: " + path, Warning::SourceChanged);
            }
            if (file.write(buffer.data(), n) != n) {
                fail(path, EIO);
            }
            remaining -= n;
            progress(n);
        }
        if (!file.flush()) {
            fail(path, EIO);
        }
        const auto after = readSource([&] { return info(in.get(), path); });
        if (after.st_size != st.st_size || after.st_mtim.tv_sec != st.st_mtim.tv_sec
            || after.st_mtim.tv_nsec != st.st_mtim.tv_nsec || after.st_ctim.tv_sec != st.st_ctim.tv_sec
            || after.st_ctim.tv_nsec != st.st_ctim.tv_nsec) {
            throw SourceError("Source changed during copy: " + path, Warning::SourceChanged);
        }
        const Name temp = QFile::encodeName(file.fileName().section('/', -1)).toStdString();
        setAttributes(file.handle(), attributes(st), path);
        install(dest, temp, dest, name, path, sync);
        file.setAutoRemove(false);
    }

    void copySpecial(int source, int dest, const Name &name, const Entry &entry, const Name &path, bool sync)
    {
        if (!(S_ISLNK(entry.attrs.mode) || S_ISSOCK(entry.attrs.mode) || S_ISFIFO(entry.attrs.mode))) {
            warn("Skipping device or unsupported special file " + path);
            return;
        }
        // Creating a symlink or special file doesn't return an fd. Keep its
        // name private until its ownership, mode and timestamp are complete.
        const Name tmp = ".mx-user-" + QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString();
        if (mkdirat(dest, tmp.c_str(), 0700) < 0) {
            failDestinationEntry(path);
        }
        const auto removeDir = qScopeGuard([&] { unlinkat(dest, tmp.c_str(), AT_REMOVEDIR); });
        Fd stage(openat(dest, tmp.c_str(), directoryFlags), path);
        const auto dir = info(stage.get(), path);
        if (dir.st_uid != geteuid() || (dir.st_mode & 0077) != 0) {
            errno = EPERM;
            metadataFailure("Cannot privately stage special file " + path, Warning::SkippedEntry);
            return;
        }
        if (S_ISLNK(entry.attrs.mode)) {
            if (symlinkat(readSource([&] { return linkTarget(source, path); }).c_str(), stage.get(), "entry") < 0) {
                metadataFailure(path, Warning::SkippedEntry);
                return;
            }
        } else if (mknodat(stage.get(), "entry", (entry.attrs.mode & S_IFMT) | 0600, entry.rdev) < 0) {
            metadataFailure(path, Warning::SkippedEntry);
            return;
        }
        const auto removeTemp = qScopeGuard([&] { unlinkat(stage.get(), "entry", 0); });
        const timespec times[] {{0, UTIME_OMIT}, entry.attrs.mtime};
        if (fchownat(stage.get(), "entry", owner ? owner->uid : entry.attrs.uid, owner ? owner->gid : entry.attrs.gid,
                     AT_SYMLINK_NOFOLLOW) < 0
            || (!S_ISLNK(entry.attrs.mode) && fchmodat(stage.get(), "entry", profileMode(entry.attrs.mode), 0) < 0)
            || utimensat(stage.get(), "entry", times, AT_SYMLINK_NOFOLLOW) < 0) {
            metadataFailure(path);
        }
        install(stage.get(), "entry", dest, name, path, sync);
    }
};
} // namespace

ProfileCopyResult copyProfile(const QString &source, const QString &destination, bool sync, std::optional<CopyOwner> owner)
{
    try {
        Fd from(open("/", directoryFlags), "/");
        openRoot(from, source, false);
        Transfer transfer(owner);
        Entry tree;
        tree.remember(info(from.get(), source.toStdString()));
        transfer.scan(from.get(), tree, source.toStdString());
        Fd to(open("/", directoryFlags), "/");
        openRoot(to, destination, true);
        transfer.copy(from.get(), to.get(), tree, destination.toStdString(), sync);
        if (sync) {
            transfer.prune(to.get(), tree, destination.toStdString());
        }
        return transfer.finish();
    } catch (const std::exception &error) {
        std::fprintf(stderr, "%s\n", error.what());
        return ProfileCopyResult::Failed;
    }
}
