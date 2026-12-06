/**********************************************************************
 *  helper.cpp
 **********************************************************************
 * Copyright (C) 2026-2026 MX Authors
 *
 * Authors: Adrian
 *          MX Linux <http://mxlinux.org>
 *          OpenAI Codex
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 **********************************************************************/

// Privileged helper for mx-user.
//
// Security model: this binary runs as root via pkexec. It exposes a fixed set
// of *named operations* (add-user, del-user, set-autologin, ...). Every command
// line it runs is built from internal constants; the only data accepted from the
// caller are scalar parameters (user/group names, a shell from the allow-list, a
// display-manager session token, and paths constrained to /home), each of which
// is validated before use. There is intentionally no generic "run this command"
// entry point, so a caller cannot inject paths, options, scripts, or commands.

#include "common.h"
#include "profilecopy.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QProcess>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSettings>
#include <QStringList>
#include <QTemporaryFile>

#include <cstdio>
#include <grp.h>
#include <pwd.h>

namespace
{
struct ProcessResult
{
    bool started = false;
    int exitCode = 1;
    QProcess::ExitStatus exitStatus = QProcess::NormalExit;
    QByteArray standardOutput;
    QByteArray standardError;
};

void writeAndFlush(FILE *stream, const QByteArray &data)
{
    if (!data.isEmpty()) {
        std::fwrite(data.constData(), 1, static_cast<size_t>(data.size()), stream);
        std::fflush(stream);
    }
}

void printError(const QString &message)
{
    writeAndFlush(stderr, message.toUtf8() + '\n');
}

[[nodiscard]] QByteArray readHelperInput()
{
    QFile input;
    if (!input.open(stdin, QIODevice::ReadOnly)) {
        return {};
    }
    return input.readAll();
}

// --------------------------------------------------------------------------
// Parameter validation
// --------------------------------------------------------------------------

[[nodiscard]] bool matchesPattern(const QString &value, const QString &pattern)
{
    const QRegularExpression rx(QRegularExpression::anchoredPattern(pattern));
    return rx.match(value).hasMatch();
}

[[nodiscard]] bool isUserName(const QString &value)
{
    return matchesPattern(value, QStringLiteral(R"([A-Za-z_][A-Za-z0-9_-]*[$]?)"));
}

// Escape a validated user name for use as a literal in a sed regex. Names are
// limited to [A-Za-z0-9_-] plus an optional trailing '$', which is the only
// regex metacharacter they can contain.
[[nodiscard]] QString sedLiteral(const QString &user)
{
    QString escaped = user;
    return escaped.replace(QLatin1Char('$'), QLatin1String("[$]"));
}

[[nodiscard]] bool isGroupName(const QString &value)
{
    return matchesPattern(value, QStringLiteral(R"([A-Za-z0-9_][A-Za-z0-9_.-]*[$]?)"));
}

[[nodiscard]] bool isGroupList(const QString &value)
{
    if (value.isEmpty()) {
        return true; // empty list clears supplementary groups
    }
    const QStringList groups = value.split(',');
    for (const QString &group : groups) {
        if (!isGroupName(group)) {
            return false;
        }
    }
    return true;
}

// A display-manager session identifier such as "plasma", "plasmax11" or
// "plasma.desktop"; empty means "do not touch the session".
[[nodiscard]] bool isSessionToken(const QString &value)
{
    return value.isEmpty() || matchesPattern(value, QStringLiteral(R"([A-Za-z0-9._-]+)"));
}

[[nodiscard]] bool hasNoTraversal(const QString &path)
{
    if (path.contains(QChar(u'\0')) || path.contains('\n') || path.contains('\r')) {
        return false;
    }
    const QStringList parts = path.split('/');
    return !parts.contains(QStringLiteral(".."));
}

[[nodiscard]] bool isAbsoluteSafePath(const QString &path)
{
    if (!path.startsWith('/') || !hasNoTraversal(path)) {
        return false;
    }
    for (const QChar c : path) {
        if (c.unicode() < 0x20) {
            return false;
        }
    }
    return true;
}

// The canonical home of `user`, which must be /home/<user>: every operation
// here assumes that layout. If the account database records a different home,
// an old /home/<user> may be a leftover, and acting on it would change the
// wrong files; such accounts are refused. Empty on refusal.
[[nodiscard]] QString canonicalHome(const QString &user)
{
    const QString expected = QStringLiteral("/home/%1").arg(user);
    const passwd *pw = getpwnam(user.toLocal8Bit().constData());
    if (pw == nullptr) {
        printError(QStringLiteral("Unknown account: %1").arg(user));
        return {};
    }
    const QString recorded = QString::fromLocal8Bit(pw->pw_dir);
    const QString homeReal = QFileInfo(expected).canonicalFilePath();
    if (!homeReal.isEmpty() && QFileInfo(recorded).canonicalFilePath() == homeReal) {
        return homeReal;
    }
    if (QDir::cleanPath(recorded) != expected) {
        printError(QStringLiteral("The home folder of %1 is %2, not %3; this layout is not supported.")
                       .arg(user, recorded, expected));
    } else {
        printError(QStringLiteral("The home folder %1 does not exist.").arg(expected));
    }
    return {};
}

// Resolve `requested` against `user`'s home (/home/<user>), following symlinks,
// and confirm the result is the home itself or strictly inside it. On success,
// *safe receives the canonical, symlink-resolved path (no trailing slash).
//
// This binds every file operation to the named user's own home, so a caller
// cannot reach another user's home (cross-user) or escape /home through a symlink
// (the canonical path of e.g. ~/link -> /etc lands outside the home and is
// rejected). Because containment is checked against the resolved home directory
// rather than a regex over the path, usernames are matched verbatim, including
// machine accounts ending in '$'.
[[nodiscard]] bool resolveWithinHome(const QString &user, const QString &requested, QString *safe)
{
    if (!isUserName(user) || requested.contains(QChar(u'\0')) || requested.contains('\n')
        || requested.contains('\r')) {
        return false;
    }
    const QString homeReal = canonicalHome(user);
    if (homeReal.isEmpty()) {
        return false;
    }
    const QString clean = QDir::cleanPath(requested);
    if (!clean.startsWith('/')) {
        return false;
    }

    const auto contained = [&homeReal](const QString &p) {
        return p == homeReal || p.startsWith(homeReal + '/');
    };

    QString resolved = QFileInfo(clean).canonicalFilePath();
    if (resolved.isEmpty()) {
        // Target does not exist yet (e.g. ~/.recently-used): validate its parent,
        // which must exist and resolve inside the home, then re-attach the name.
        const QString name = QFileInfo(clean).fileName();
        if (name.isEmpty() || name == QLatin1String(".") || name == QLatin1String("..")) {
            return false;
        }
        const QString parentReal = QFileInfo(QFileInfo(clean).path()).canonicalFilePath();
        if (parentReal.isEmpty() || !contained(parentReal)) {
            return false;
        }
        resolved = parentReal + '/' + name;
    } else if (!contained(resolved)) {
        return false;
    }

    if (safe) {
        *safe = resolved;
    }
    return true;
}

// Resolve `requested` as an entry *inside* `user`'s home without following its
// final component. Only the containing directory is symlink-resolved and must be
// the home or lie within it; the final name is re-attached verbatim. On success,
// *safe receives <canonical parent>/<name>.
//
// Use this for operations that act on the entry itself rather than on what it
// points to (deletion): if the entry is a symlink, `rm -rf` on this path unlinks
// the symlink instead of recursively deleting its target. The home directory
// itself can never be returned, since the result always has a final component
// below a contained parent.
[[nodiscard]] bool resolveEntryWithinHome(const QString &user, const QString &requested, QString *safe)
{
    if (!isUserName(user) || requested.contains(QChar(u'\0')) || requested.contains('\n')
        || requested.contains('\r')) {
        return false;
    }
    const QString homeReal = canonicalHome(user);
    if (homeReal.isEmpty()) {
        return false;
    }
    const QString clean = QDir::cleanPath(requested);
    if (!clean.startsWith('/')) {
        return false;
    }
    const QString name = QFileInfo(clean).fileName();
    if (name.isEmpty() || name == QLatin1String(".") || name == QLatin1String("..")) {
        return false;
    }
    const QString parentReal = QFileInfo(QFileInfo(clean).path()).canonicalFilePath();
    if (parentReal.isEmpty() || (parentReal != homeReal && !parentReal.startsWith(homeReal + '/'))) {
        return false;
    }
    if (safe) {
        *safe = parentReal + '/' + name;
    }
    return true;
}

// Copy destinations are restricted to the only places the GUI is meant to copy
// into: anywhere under /home (another user's profile) or under a removable-media
// mount root. This is an allowlist, not a denylist — a root-run transfer (including
// the destructive sync mode) therefore can never target an
// unexpected top-level location such as /opt, /srv, /tmp, /run or a bare mount root.
[[nodiscard]] bool isAllowedCopyDestination(const QString &path)
{
    static const QStringList roots {"/home", "/media", "/mnt", "/run/media"};
    for (const QString &root : roots) {
        if (path.startsWith(root + '/')) {
            return true;
        }
    }
    return false;
}

// Validate a copy destination: absolute, traversal-free, and within an allowed
// destination root (checked on the symlink-resolved path so a symlink into, say,
// /etc cannot slip through).
[[nodiscard]] bool resolveCopyDestination(const QString &requested, QString *safe)
{
    if (!isAbsoluteSafePath(requested)) {
        return false;
    }
    const QString clean = QDir::cleanPath(requested);
    QString resolved = QFileInfo(clean).canonicalFilePath();
    if (resolved.isEmpty()) {
        // The transfer creates the final directory if its parent exists.
        const QString name = QFileInfo(clean).fileName();
        if (name.isEmpty() || name == QLatin1String(".") || name == QLatin1String("..")) {
            return false;
        }
        const QString parentReal = QFileInfo(QFileInfo(clean).path()).canonicalFilePath();
        if (parentReal.isEmpty()) {
            return false;
        }
        resolved = parentReal + '/' + name;
    }
    if (!isAllowedCopyDestination(resolved)) {
        return false;
    }
    if (safe) {
        *safe = resolved;
    }
    return true;
}

[[nodiscard]] bool isAllowedShell(const QString &path)
{
    if (!matchesPattern(path, QStringLiteral(R"(/[A-Za-z0-9._/-]+)")) || !hasNoTraversal(path)) {
        return false;
    }
    const QFileInfo info(path);
    if (!info.exists() || !info.isExecutable()) {
        return false;
    }
    // Prefer membership in /etc/shells; if it is unreadable, accept any existing
    // executable that already passed the character/traversal checks above.
    QFile shells(QStringLiteral("/etc/shells"));
    if (shells.open(QIODevice::ReadOnly | QIODevice::Text)) {
        while (!shells.atEnd()) {
            const QString line = QString::fromUtf8(shells.readLine()).trimmed();
            if (line == path) {
                return true;
            }
        }
        return false;
    }
    return true;
}

// --------------------------------------------------------------------------
// Tool resolution and execution
// --------------------------------------------------------------------------

[[nodiscard]] const QHash<QString, QStringList> &toolPaths()
{
    static const QHash<QString, QStringList> commands {
        {"addgroup", {"/usr/sbin/addgroup", "/sbin/addgroup", "/usr/bin/addgroup"}},
        {"adduser", {"/usr/sbin/adduser", "/sbin/adduser", "/usr/bin/adduser"}},
        {"delgroup", {"/usr/sbin/delgroup", "/sbin/delgroup", "/usr/bin/delgroup"}},
        {"deluser", {"/usr/sbin/deluser", "/sbin/deluser", "/usr/bin/deluser"}},
        {"find", {"/usr/bin/find", "/bin/find"}},
        {"gpasswd", {"/usr/bin/gpasswd", "/sbin/gpasswd", "/bin/gpasswd"}},
        {"grep", {"/usr/bin/grep", "/bin/grep"}},
        {"groupadd", {"/usr/sbin/groupadd", "/sbin/groupadd", "/usr/bin/groupadd"}},
        {"groupdel", {"/usr/sbin/groupdel", "/sbin/groupdel", "/usr/bin/groupdel"}},
        {"groupmod", {"/usr/sbin/groupmod", "/sbin/groupmod", "/usr/bin/groupmod"}},
        {"killall", {"/usr/bin/killall", "/bin/killall"}},
        {"passwd", {"/usr/bin/passwd", "/sbin/passwd", "/bin/passwd"}},
        {"rm", {"/usr/bin/rm", "/bin/rm"}},
        {"sed", {"/usr/bin/sed", "/bin/sed"}},
        {"setpriv", {"/usr/bin/setpriv", "/bin/setpriv"}},
        {"timeout", {"/usr/bin/timeout", "/bin/timeout"}},
        {"useradd", {"/usr/sbin/useradd", "/sbin/useradd", "/usr/bin/useradd"}},
        {"userdel", {"/usr/sbin/userdel", "/sbin/userdel", "/usr/bin/userdel"}},
        {"usermod", {"/usr/sbin/usermod", "/sbin/usermod", "/usr/bin/usermod"}},
        {"xargs", {"/usr/bin/xargs", "/bin/xargs"}},
    };
    return commands;
}

[[nodiscard]] QString resolveBinary(const QStringList &candidates)
{
    for (const QString &candidate : candidates) {
        const QFileInfo info(candidate);
        if (info.exists() && info.isExecutable()) {
            return candidate;
        }
    }
    return {};
}

[[nodiscard]] QString resolveTool(const QString &key)
{
    return resolveBinary(toolPaths().value(key));
}

[[nodiscard]] bool toolAvailable(const QString &key)
{
    return !resolveTool(key).isEmpty();
}

[[nodiscard]] ProcessResult runProcess(const QString &program, const QStringList &args, const QByteArray &input = {})
{
    ProcessResult result;

    QProcess process;
    process.start(program, args, QIODevice::ReadWrite);
    if (!process.waitForStarted()) {
        result.standardError = QString("Failed to start %1").arg(program).toUtf8();
        result.exitCode = 127;
        return result;
    }

    result.started = true;
    if (!input.isEmpty()) {
        process.write(input);
    }
    process.closeWriteChannel();
    process.waitForFinished(-1);

    result.exitStatus = process.exitStatus();
    result.exitCode = process.exitCode();
    result.standardOutput = process.readAllStandardOutput();
    result.standardError = process.readAllStandardError();
    return result;
}

[[nodiscard]] int relayResult(const ProcessResult &result)
{
    writeAndFlush(stdout, result.standardOutput);
    writeAndFlush(stderr, result.standardError);
    if (!result.started) {
        return result.exitCode;
    }
    return result.exitStatus == QProcess::NormalExit ? result.exitCode : 1;
}

// Run an allow-listed tool with a fixed argument list and relay its output.
int runTool(const QString &key, const QStringList &args, const QByteArray &input = {})
{
    const QString program = resolveTool(key);
    if (program.isEmpty()) {
        printError(QString("Command is not available: %1").arg(key));
        return 127;
    }
    return relayResult(runProcess(program, args, input));
}

// --------------------------------------------------------------------------
// Display-manager autologin configuration
// --------------------------------------------------------------------------

const QString LightdmConf = QStringLiteral("/etc/lightdm/lightdm.conf");
const QString SddmKdeConf = QStringLiteral("/etc/sddm.conf.d/kde_settings.conf");
const QString SddmConf = QStringLiteral("/etc/sddm.conf");
const QString PlasmaConf = QStringLiteral("/etc/plasmalogin.conf.d/autologin.conf");

// Returns the active sddm configuration file (kde variant preferred), or empty.
[[nodiscard]] QString sddmConfFile()
{
    if (QFileInfo::exists(SddmKdeConf)) {
        return SddmKdeConf;
    }
    if (QFileInfo::exists(SddmConf)) {
        return SddmConf;
    }
    return {};
}

// SDDM reads /usr/lib/sddm/sddm.conf.d, then /etc/sddm.conf.d (each directory's
// *.conf in alphabetical order), then /etc/sddm.conf; later values win. With
// `localOnly`, the package-owned /usr/lib drop-ins are left out (they are never
// edited). Only existing files are returned.
[[nodiscard]] QStringList sddmConfFiles(bool localOnly)
{
    QStringList dirs {QStringLiteral("/etc/sddm.conf.d")};
    if (!localOnly) {
        dirs.prepend(QStringLiteral("/usr/lib/sddm/sddm.conf.d"));
    }
    QStringList files;
    for (const QString &dirPath : std::as_const(dirs)) {
        const QDir dir(dirPath);
        for (const QString &name : dir.entryList({QStringLiteral("*.conf")}, QDir::Files, QDir::Name)) {
            files << dir.filePath(name);
        }
    }
    if (QFileInfo::exists(SddmConf)) {
        files << SddmConf;
    }
    return files;
}

// --------------------------------------------------------------------------
// Operations
// --------------------------------------------------------------------------

[[nodiscard]] int opAddUser(const QStringList &args)
{
    // <username> <shell> [<comma-separated groups>]
    if (args.size() < 2 || args.size() > 3) {
        printError(QStringLiteral("add-user requires <username> <shell> [groups]"));
        return 1;
    }
    const QString user = args.at(0);
    const QString shell = args.at(1);
    const QString groups = args.size() == 3 ? args.at(2) : QString();
    if (!isUserName(user) || !isAllowedShell(shell) || !isGroupList(groups)) {
        printError(QStringLiteral("add-user: invalid parameters"));
        return 1;
    }

    if (toolAvailable(QStringLiteral("adduser"))) {
        // Detect the option spelling supported by this adduser implementation.
        const ProcessResult help = runProcess(resolveTool(QStringLiteral("adduser")), {QStringLiteral("--help")});
        const QString helpText = QString::fromUtf8(help.standardOutput + help.standardError);
        const QString commentOption
            = helpText.contains(QLatin1String("--comment")) ? QStringLiteral("--comment") : QStringLiteral("--gecos");
        const QString allowBadNames = helpText.contains(QLatin1String("--allow-bad-names"))
            ? QStringLiteral("--allow-bad-names")
            : QStringLiteral("--force-badname");
        return runTool(QStringLiteral("adduser"),
                       {"--disabled-login", allowBadNames, "--shell", shell, commentOption, user, user});
    }
    if (toolAvailable(QStringLiteral("useradd"))) {
        QStringList useraddArgs {"-m", "-s", shell, "-c", user};
        if (!groups.isEmpty()) {
            useraddArgs << "-G" << groups;
        }
        useraddArgs << user;
        return runTool(QStringLiteral("useradd"), useraddArgs);
    }
    printError(QStringLiteral("No suitable user creation tool found (adduser or useradd)"));
    return 127;
}

[[nodiscard]] int opSetPassword(const QStringList &args)
{
    if (args.size() != 1 || !isUserName(args.constFirst())) {
        printError(QStringLiteral("set-password requires exactly one valid username"));
        return 1;
    }
    return runTool(QStringLiteral("passwd"), {args.constFirst()}, readHelperInput());
}

[[nodiscard]] int opGroupMember(const QStringList &args, bool add)
{
    // <username> <group>
    if (args.size() != 2 || !isUserName(args.at(0)) || !isGroupName(args.at(1))) {
        printError(QStringLiteral("group membership change requires <username> <group>"));
        return 1;
    }
    return runTool(QStringLiteral("gpasswd"), {add ? "-a" : "-d", args.at(0), args.at(1)});
}

// Apply the operator's explicit edits in one authorization. Consult the current
// group between edits; another administrator may already have made the change.
[[nodiscard]] int opUpdateGroups(const QStringList &args)
{
    if (args.size() != 3 || !isUserName(args.at(0)) || !isGroupList(args.at(1)) || !isGroupList(args.at(2))) {
        printError(QStringLiteral("update-groups requires <user> <removals> <additions>"));
        return 1;
    }
    const QByteArray login = args.at(0).toLocal8Bit();
    const passwd *account = getpwnam(login.constData());
    if (!account) {
        printError(QStringLiteral("Unknown account: %1").arg(args.at(0)));
        return 1;
    }
    const gid_t primary = account->pw_gid;
    const QStringList removals = args.at(1).split(',', Qt::SkipEmptyParts);
    const QStringList additions = args.at(2).split(',', Qt::SkipEmptyParts);
    for (const QString &g : additions) {
        if (removals.contains(g)) {
            printError(QStringLiteral("Conflicting membership changes for %1.").arg(g));
            return 1;
        }
    }
    enum class Change { Done, Needed, Refused };
    const auto changeFor = [&](const QString &name, bool add) {
        errno = 0;
        const group *entry = getgrnam(name.toLocal8Bit().constData());
        if (!entry) {
            return !add && (errno == 0 || errno == ENOENT || errno == ESRCH) ? Change::Done : Change::Refused;
        }
        if (entry->gr_gid == primary) {
            return add ? Change::Done : Change::Refused;
        }
        bool member = false;
        for (char **it = entry->gr_mem; it && *it; ++it) {
            if (login == *it) {
                member = true;
                break;
            }
        }
        return member == add ? Change::Done : Change::Needed;
    };
    int status = 0;
    for (bool add : {false, true}) {
        const QStringList &groups = add ? additions : removals;
        for (const QString &name : groups) {
            const Change change = changeFor(name, add);
            if (change == Change::Done) {
                continue;
            }
            if (change == Change::Refused) {
                printError(QStringLiteral("Cannot change supplementary membership in %1.").arg(name));
                status = 1;
                continue;
            }
            const QString tool = resolveTool(QStringLiteral("gpasswd"));
            if (tool.isEmpty()) {
                printError(QStringLiteral("Command is not available: gpasswd"));
                return 127;
            }
            const auto result = runProcess(tool, {add ? "-a" : "-d", args.at(0), name});
            if ((!result.started || result.exitStatus != QProcess::NormalExit || result.exitCode != 0)
                && changeFor(name, add) != Change::Done) {
                printError(QStringLiteral("Could not update membership in %1.").arg(name));
                status = relayResult(result);
                if (status == 126 || status == 127) {
                    return status;
                }
            }
        }
    }
    return status;
}

[[nodiscard]] int opSetGroups(const QStringList &args)
{
    // <username> <comma-separated groups (may be empty)>
    if (args.isEmpty() || args.size() > 2 || !isUserName(args.at(0))) {
        printError(QStringLiteral("set-groups requires <username> [groups]"));
        return 1;
    }
    const QString groups = args.size() == 2 ? args.at(1) : QString();
    if (!isGroupList(groups)) {
        printError(QStringLiteral("set-groups: invalid group list"));
        return 1;
    }
    return runTool(QStringLiteral("usermod"), {"-G", groups, args.at(0)});
}

[[nodiscard]] int opDelUser(const QStringList &args)
{
    // <username> [--remove-home]
    if (args.isEmpty() || !isUserName(args.constFirst()) || args.size() > 2
        || (args.size() == 2 && args.at(1) != QLatin1String("--remove-home"))) {
        printError(QStringLiteral("del-user requires <username> [--remove-home]"));
        return 1;
    }
    const QString user = args.constFirst();
    const bool removeHome = args.contains(QStringLiteral("--remove-home"));
    if (toolAvailable(QStringLiteral("deluser"))) {
        // Keep site settings (including backups and DHOME), overriding just the
        // two deletion flags. deluser has no command-line option to clear them.
        QTemporaryFile config(QStringLiteral("/run/mx-user-deluser-XXXXXX"));
        if (!config.open()) {
            printError(config.errorString());
            return 1;
        }
        for (const QString &path : {QStringLiteral("/etc/adduser.conf"), QStringLiteral("/etc/deluser.conf")}) {
            if (!QFileInfo::exists(path)) {
                continue;
            }
            QFile source(path);
            if (!source.open(QIODevice::ReadOnly)) {
                printError(source.errorString());
                return 1;
            }
            const QByteArray contents = source.readAll();
            if (source.error() != QFileDevice::NoError || config.write(contents) != contents.size()
                || config.write("\n") != 1) {
                printError(QStringLiteral("Could not copy the deluser configuration"));
                return 1;
            }
        }
        const QByteArray scope = "REMOVE_HOME=0\nREMOVE_ALL_FILES=0\n";
        if (config.write(scope) != scope.size() || !config.flush()) {
            printError(config.errorString());
            return 1;
        }
        QStringList delArgs {"--conf", config.fileName()};
        if (removeHome) {
            delArgs << "--remove-home";
        }
        return runTool(QStringLiteral("deluser"), delArgs << user);
    }
    if (toolAvailable(QStringLiteral("userdel"))) {
        return runTool(QStringLiteral("userdel"), removeHome ? QStringList {"-r", user} : QStringList {user});
    }
    printError(QStringLiteral("No suitable user removal tool found (deluser or userdel)"));
    return 127;
}

[[nodiscard]] int opKillUser(const QStringList &args)
{
    if (args.size() != 1 || !isUserName(args.constFirst())) {
        printError(QStringLiteral("kill-user requires exactly one valid username"));
        return 1;
    }
    const QString user = args.constFirst();
    // Best effort: terminate, then force-kill any remaining processes.
    runTool(QStringLiteral("timeout"), {"5s", "killall", "-w", "-u", user});
    runTool(QStringLiteral("timeout"), {"5s", "killall", "-9", "-w", "-u", user});
    return 0;
}

[[nodiscard]] int opAddGroup(const QStringList &args)
{
    // <groupname> <system|user>
    if (args.size() != 2 || !isGroupName(args.at(0))) {
        printError(QStringLiteral("add-group requires <groupname> <system|user>"));
        return 1;
    }
    const QString group = args.at(0);
    const bool systemGroup = args.at(1) == QLatin1String("system");
    if (!systemGroup && args.at(1) != QLatin1String("user")) {
        printError(QStringLiteral("add-group: scope must be 'system' or 'user'"));
        return 1;
    }
    if (toolAvailable(QStringLiteral("addgroup"))) {
        return runTool(QStringLiteral("addgroup"),
                       systemGroup ? QStringList {group, "--system"} : QStringList {group, "--quiet"});
    }
    if (toolAvailable(QStringLiteral("groupadd"))) {
        return runTool(QStringLiteral("groupadd"),
                       systemGroup ? QStringList {"--system", group} : QStringList {group});
    }
    printError(QStringLiteral("No suitable group creation tool found (addgroup or groupadd)"));
    return 127;
}

[[nodiscard]] int opDelGroup(const QStringList &args)
{
    if (args.size() != 1 || !isGroupName(args.constFirst())) {
        printError(QStringLiteral("del-group requires exactly one valid group name"));
        return 1;
    }
    const QString group = args.constFirst();
    if (toolAvailable(QStringLiteral("delgroup"))) {
        return runTool(QStringLiteral("delgroup"), {group});
    }
    if (toolAvailable(QStringLiteral("groupdel"))) {
        return runTool(QStringLiteral("groupdel"), {group});
    }
    printError(QStringLiteral("No suitable group removal tool found (delgroup or groupdel)"));
    return 127;
}

int opRewriteHomePaths(const QStringList &args)
{
    // <owner-user> <dir under owner's home> <old-user> <new-user> [<source-dir under old-user's home>]:
    // rewrite "home/<old>" -> "home/<new>" in files under <dir>. With a source
    // dir (the copy that filled <dir>), only files with a counterpart there are
    // rewritten, so the owner's own files that were not part of the copy keep
    // their contents.
    QString dir;
    QString sourceDir;
    if ((args.size() != 4 && args.size() != 5) || !resolveWithinHome(args.at(0), args.at(1), &dir)
        || !isUserName(args.at(2)) || !isUserName(args.at(3))
        || (args.size() == 5 && !resolveWithinHome(args.at(2), args.at(4), &sourceDir))) {
        printError(QStringLiteral("rewrite-home-paths requires <owner-user> <dir under that home> <old-user> "
                                  "<new-user> [<source-dir under the old user's home>]"));
        return 1;
    }
    // Recognize configuration by its location relative to the real home. Use
    // GNU find's full-path ERE so a lookalike in Documents is never selected.
    const QString ownerHome = canonicalHome(args.at(0));
    const QString fromHome = sourceDir.isEmpty() ? ownerHome : canonicalHome(args.at(2));
    if (ownerHome.isEmpty() || fromHome.isEmpty()) {
        return 1;
    }
    if (!sourceDir.isEmpty() && QDir(fromHome).relativeFilePath(sourceDir) != QDir(ownerHome).relativeFilePath(dir)) {
        printError(QStringLiteral("The copied configuration folders must have corresponding home-relative paths."));
        return 1;
    }
    QString homePattern;
    for (QChar ch : fromHome) {
        if (QStringLiteral(R"(.^$[]()|*+?{}\)").contains(ch)) {
            homePattern += QLatin1Char('\\');
        }
        homePattern += ch;
    }
    const QStringList configNames {
        R"(\.config/(user-dirs\.dirs|gtk-[34]\.0/bookmarks|mimeapps\.list|menus/[^/]+\.menu))",
        R"(\.config/(kdeglobals|plasma-org\.kde\.plasma\.desktop-appletsrc|plasmashellrc|dolphinrc|kwinrc|kglobalshortcutsrc|konsolerc|krunnerrc))",
        R"(\.config/xfce4/(xfconf/xfce-perchannel-xml/[^/]+\.xml|panel/([^/]+/)*[^/]+\.desktop))",
        R"((\.config/autostart|\.local/share/applications|Desktop)/[^/]+\.desktop)",
        R"(\.local/share/(user-places|recently-used)\.xbel)",
        R"(\.fluxbox/(menu|keys|startup|init|apps|overlay|windowmenu|slitlist))",
        R"((\.mozilla/firefox|\.thunderbird)/(profiles\.ini|installs\.ini|[^/]+/(prefs|user)\.js))",
        R"(\.(gtk-bookmarks|bashrc|bash_profile|bash_login|profile|xinitrc|xsession|xsessionrc))"
    };
    const QString configPattern = homePattern + "/(" + configNames.join('|') + ')';
    const QStringList configFiles {"-regextype", "posix-extended", "-type", "f", "-regex", configPattern};

    // The old name must end the directory component: it has to be followed by
    // '/', the end of the line, whitespace, a quote, or a delimiter used in
    // config syntax (lists, key=value, URLs, markup). Anything else may continue
    // a different directory name, so "home/alice" leaves "home/alice2",
    // "home/alice.bak" and "home/alice+old" alone. The terminator is kept.
    // '%' is absent because in a URL "alice%20x" names a different directory;
    // braces are absent because find's "-exec ... +" rejects any argument other
    // than the final one containing "{}".
    const QString pattern = QStringLiteral("home/%1").arg(args.at(2));
    const QString script = QString(R"(s#home/%1([]/"'[:space:]:;,=<>()&?[]|$)#home/%2\1#g)")
                               .arg(sedLiteral(args.at(2)), args.at(3));

    // Run the whole find/grep/sed pass as the owner, never as root. The tree is
    // writable by that account, which could otherwise swap a directory for a
    // symlink between find selecting a file and the batched `sed -i` rewriting
    // it, and have root edit a file outside the home (e.g. /etc/passwd, which
    // contains "home/<user>:"). As the owner, sed can only change what the owner
    // could change anyway.
    const passwd *pw = getpwnam(args.at(0).toLocal8Bit().constData());
    const QString find = resolveTool(QStringLiteral("find"));
    const QString grep = resolveTool(QStringLiteral("grep"));
    const QString sed = resolveTool(QStringLiteral("sed"));
    if (pw == nullptr || pw->pw_uid == 0 || find.isEmpty() || grep.isEmpty() || sed.isEmpty()) {
        printError(QStringLiteral("rewrite-home-paths: cannot run as %1").arg(args.at(0)));
        return 1;
    }
    // find needs a working directory the owner can reach; the inherited one may
    // be the administrator's private home.
    QDir::setCurrent(QStringLiteral("/"));
    const QStringList asOwner {QStringLiteral("--reuid=%1").arg(pw->pw_uid),
                               QStringLiteral("--regid=%1").arg(pw->pw_gid),
                               "--init-groups",
                               "--inh-caps=-all",
                               "--reset-env",
                               "--"};
    if (sourceDir.isEmpty()) {
        return runTool(QStringLiteral("setpriv"), asOwner
                           + QStringList {find, "-P", dir} + configFiles + QStringList {"-exec", grep, "-IqF", "-e", pattern, "{}", ";",
                                          "-exec", sed, "-i", "-E", script, "{}", "+"});
    }

    // Candidates: <dir>/<path> for every regular file under the source. Only
    // names are read here (as root, find -P never follows symlinks); opening and
    // editing the candidates happens as the owner, like the find above. Names
    // stay raw bytes throughout, so non-UTF-8 filenames are matched exactly.
    const QString xargs = resolveTool(QStringLiteral("xargs"));
    const QString setpriv = resolveTool(QStringLiteral("setpriv"));
    if (xargs.isEmpty() || setpriv.isEmpty()) {
        printError(QStringLiteral("rewrite-home-paths: xargs or setpriv is not available"));
        return 1;
    }
    const ProcessResult listed = runProcess(find, QStringList {"-P", sourceDir} + configFiles + QStringList {"-printf", "%P\\0"});
    if (!listed.started || listed.exitStatus != QProcess::NormalExit || listed.exitCode != 0) {
        writeAndFlush(stderr, listed.standardError);
        printError(QStringLiteral("rewrite-home-paths: could not list the copied files"));
        return 1;
    }
    const QByteArray destPrefix = QFile::encodeName(dir) + '/';
    QByteArray candidates;
    for (const QByteArray &rel : listed.standardOutput.split('\0')) {
        if (!rel.isEmpty()) {
            const QString candidate = QFile::decodeName(destPrefix + rel);
            const QFileInfo target(candidate);
            if (target.isFile() && target.canonicalFilePath() == candidate && QFile::encodeName(candidate) == destPrefix + rel) {
                candidates += destPrefix + rel + '\0';
            }
        }
    }
    // grep lists the candidates that are text and contain the old path (missing
    // ones are skipped silently; its exit status only reflects that); sed then
    // rewrites exactly those.
    const ProcessResult matches = runProcess(setpriv, asOwner + QStringList {xargs, "-0", "-r", grep, "-lIZsF",
                                                                            "-e", pattern, "--"},
                                             candidates);
    // xargs exits 0 when every grep matched and 123 when some did not (or a
    // candidate was missing); anything else means setpriv, xargs or grep could
    // not run, and the partial list is not trusted.
    if (!matches.started || matches.exitStatus != QProcess::NormalExit
        || (matches.exitCode != 0 && matches.exitCode != 123)) {
        writeAndFlush(stderr, matches.standardError);
        printError(QStringLiteral("rewrite-home-paths: could not search the copied files"));
        return 1;
    }
    if (matches.standardOutput.isEmpty()) {
        return 0;
    }
    return relayResult(
        runProcess(setpriv, asOwner + QStringList {xargs, "-0", "-r", sed, "-i", "-E", script, "--"},
                   matches.standardOutput));
}

[[nodiscard]] int opRenameUser(const QStringList &args)
{
    // <old-user> <new-user>
    if (args.size() != 2 || !isUserName(args.at(0)) || !isUserName(args.at(1))) {
        printError(QStringLiteral("rename-user requires <old-user> <new-user>"));
        return 1;
    }
    const QString oldName = args.at(0);
    const QString newName = args.at(1);

    const passwd *account = getpwnam(oldName.toLocal8Bit().constData());
    const QDir proc(QStringLiteral("/proc"));
    if (!account || !proc.exists(QStringLiteral("self/status"))) {
        printError(QStringLiteral("Could not check whether %1 is in use.").arg(oldName));
        return 1;
    }
    const QByteArray uid = QByteArray::number(account->pw_uid);
    // Check real, effective, saved and filesystem UIDs. usermod independently rechecks a busy
    // account at the point of mutation if a process starts after this scan.
    for (const QString &pid : proc.entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
        bool numeric = false;
        pid.toUInt(&numeric);
        if (!numeric) {
            continue;
        }
        QFile status(proc.filePath(pid + "/status"));
        if (!status.open(QIODevice::ReadOnly)) {
            if (!QFileInfo::exists(status.fileName())) {
                continue; // process exited
            }
            printError(QStringLiteral("Cannot check the owner of process %1.").arg(pid));
            return 1;
        }
        for (const auto &line : status.readAll().split('\n')) {
            if (line.startsWith("Uid:")) {
                const auto ids = line.simplified().split(' ');
                if (ids.contains(uid)) {
                    printError(QStringLiteral("%1 has running processes. Ask the user to log out and stop any remaining user services before retrying.").arg(oldName));
                    return 1;
                }
                break;
            }
        }
        if (status.error() != QFileDevice::NoError && QFileInfo::exists(status.fileName())) {
            printError(QStringLiteral("Cannot read the owner of process %1.").arg(pid));
            return 1;
        }
    }

    const int renameCode = runTool(
        QStringLiteral("usermod"),
        {"--login", newName, "--move-home", "--home", QStringLiteral("/home/%1").arg(newName), oldName});
    if (renameCode != 0) {
        return renameCode == RenamePartiallyCompleted ? 1 : renameCode;
    }

    // Update the GECOS/full-name field if it referenced the old name (whole word).
    QStringList completed, failed;
    const auto record = [&](int result, const QString &step) {
        (result == 0 ? completed : failed) << step;
    };
    gid_t primaryGid = 0;
    bool havePrimaryGid = false;
    if (const passwd *pw = getpwnam(newName.toLocal8Bit().constData())) {
        primaryGid = pw->pw_gid;
        havePrimaryGid = true;
        const QString gecos = QString::fromLocal8Bit(pw->pw_gecos);
        const QRegularExpression boundary(
            QString(R"((?<![A-Za-z0-9_-])%1(?![A-Za-z0-9_-]))").arg(QRegularExpression::escape(oldName)));
        QString updated = gecos;
        updated.replace(boundary, newName);
        if (updated != gecos) {
            record(runTool(QStringLiteral("usermod"), {"-c", updated, newName}), QStringLiteral("account description update"));
        }
    } else {
        failed << QStringLiteral("renamed account lookup for description and personal group");
    }

    // Rename the user's personal group if it shared the old name (best effort).
    // Only when it is this account's primary group: a namesake group that is not
    // (e.g. a project group, with the account's primary group being "users")
    // belongs to whoever uses it and keeps its name.
    errno = 0;
    const group *gr = getgrnam(oldName.toLocal8Bit().constData());
    if (havePrimaryGid && gr && gr->gr_gid == primaryGid) {
        record(runTool(QStringLiteral("groupmod"), {"--new-name", newName, oldName}), QStringLiteral("personal group rename"));
    } else if (havePrimaryGid && !gr && errno && errno != ENOENT && errno != ESRCH) {
        failed << QStringLiteral("personal group lookup");
    }

    record(opRewriteHomePaths({newName, QStringLiteral("/home/%1").arg(newName), oldName, newName}),
           QStringLiteral("configuration path update"));
    if (!failed.isEmpty()) {
        if (!completed.isEmpty()) {
            printError(QStringLiteral("Completed the %1.").arg(completed.join(QStringLiteral(" and "))));
        }
        printError(QStringLiteral("Could not complete the %1.").arg(failed.join(QStringLiteral(" and "))));
        return RenamePartiallyCompleted;
    }

    return 0;
}

[[nodiscard]] int opRemoveHomePath(const QStringList &args)
{
    // <user> <path under that user's home>
    QString safe;
    // The final component is not resolved, so a symlinked entry (e.g. ~/.mozilla
    // -> ~/Documents, or ~/.recently-used -> .) is unlinked, never its target.
    if (args.size() != 2 || !resolveEntryWithinHome(args.at(0), args.at(1), &safe)) {
        printError(QStringLiteral("remove-home-path requires <user> <path under that user's home>"));
        return 1;
    }
    return runTool(QStringLiteral("rm"), {"-rf", "--", safe});
}

[[nodiscard]] int opCleanOpenOfficeLocks(const QStringList &args)
{
    // <user> <home dir>
    QString safe;
    if (args.size() != 2 || !resolveWithinHome(args.at(0), args.at(1), &safe)) {
        printError(QStringLiteral("clean-openoffice-locks requires <user> <home dir>"));
        return 1;
    }
    return runTool(QStringLiteral("find"),
                   {safe + "/.openoffice.org", "-type", "f", "-name", ".lock", "-delete"});
}

// A browsed destination has no login name attached to it. Check account homes
// by location so aliases and accounts with a nonstandard home are covered.
QString accountWithHome(const QStringList &canonicalPaths)
{
    QString account;
    setpwent();
    while (const passwd *pw = getpwent()) {
        const QString home = QFileInfo(QString::fromLocal8Bit(pw->pw_dir)).canonicalFilePath();
        if (!home.isEmpty() && canonicalPaths.contains(home)) {
            account = QString::fromLocal8Bit(pw->pw_name);
            break;
        }
    }
    endpwent();
    return account;
}

[[nodiscard]] int opRsyncCopy(QStringList args)
{
    // <from-user> <from-dir under that home> <to-dir> <sync|copy> [<to-user>] [--folder|--home]
    //
    // With <to-user>, this is a copy into that account: <to-dir> must resolve
    // inside its home, and everything the transfer writes is owned by that account. All
    // of this is checked before anything is transferred, so a destination that
    // links out of the home (e.g. ~/Documents -> /media/data/Documents) is
    // refused up front rather than copied into and then left with the source
    // account's ownership. <to-dir> must lie under an allowed destination root
    // in both modes; without <to-user> it is a browsed directory and ownership
    // is preserved.
    QString fromSafe;
    QString toSafe;
    QString scope;
    if (!args.isEmpty() && (args.last() == "--folder" || args.last() == "--home")) {
        scope = args.takeLast();
    }
    if ((args.size() != 4 && args.size() != 5) || !isUserName(args.at(0))
        || (args.size() == 5 && !isUserName(args.at(4)))) {
        printError(QStringLiteral(
            "rsync-copy requires <from-user> <from-dir under that home> <to-dir> <sync|copy> [<to-user>]"));
        return 1;
    }
    // Check the account homes first and stop at once: their message explains an
    // unsupported layout and must be the last line (the GUI shows only that).
    const bool toAccount = args.size() == 5;
    const QString sourceHome = canonicalHome(args.at(0));
    const QString targetHome = toAccount ? canonicalHome(args.at(4)) : QString();
    if (sourceHome.isEmpty() || (toAccount && targetHome.isEmpty())) {
        return 1;
    }
    if (!resolveWithinHome(args.at(0), args.at(1), &fromSafe)) {
        printError(QStringLiteral("The source %1 is not inside the home folder of %2. Nothing was copied.")
                       .arg(args.at(1), args.at(0)));
        return 1;
    }
    const bool sync = args.at(3) == QLatin1String("sync");
    if (!sync && args.at(3) != QLatin1String("copy")) {
        printError(QStringLiteral("rsync-copy: mode must be 'sync' or 'copy'"));
        return 1;
    }
    uid_t toUid = 0;
    gid_t toGid = 0;
    if (toAccount) {
        const QString &toUser = args.at(4);
        // IDs are copied out: the static passwd buffer is reused by later lookups.
        const passwd *toPw = getpwnam(toUser.toLocal8Bit().constData());
        if (toPw == nullptr || toPw->pw_uid == 0) {
            printError(QStringLiteral("rsync-copy: invalid destination account"));
            return 1;
        }
        toUid = toPw->pw_uid;
        toGid = toPw->pw_gid;
        QString allowed;
        if (!resolveCopyDestination(args.at(2), &allowed) || !resolveWithinHome(toUser, allowed, &toSafe)) {
            printError(QStringLiteral("The destination %1 is not inside the home folder of %2 (it may link to "
                                      "another location). Nothing was copied.")
                           .arg(args.at(2), toUser));
            return 1;
        }
    } else if (!resolveCopyDestination(args.at(2), &toSafe)) {
        printError(QStringLiteral("rsync-copy: destination %1 is not allowed").arg(args.at(2)));
        return 1;
    }
    // Older GUIs supply only paths. A request for a subdirectory remains a
    // folder copy even if that directory is a link to the entire home.
    const bool requestedHome = QDir::cleanPath(args.at(1)) == QStringLiteral("/home/") + args.at(0);
    const bool folder = !requestedHome || scope == "--folder";
    if (folder && (scope == "--home" || fromSafe == sourceHome || (toAccount && toSafe == targetHome))) {
        printError(QStringLiteral("A folder copy cannot use an entire account home. Nothing was copied."));
        return 1;
    }
    if (!toAccount) {
        QStringList destinations {toSafe};
        if (folder) {
            // The GUI appends the folder name after the operator chooses a base.
            destinations << QFileInfo(QFileInfo(args.at(2)).absolutePath()).canonicalFilePath();
        }
        const QString owner = accountWithHome(destinations);
        if (!owner.isEmpty()) {
            printError(QStringLiteral("This destination is the home of %1. Select the recipient by account name "
                                      "or choose a separate backup folder. Nothing was copied.").arg(owner));
            return 1;
        }
    }
    const QString loginHome = canonicalAccountHome(currentLogname());
    if (loginHome.isEmpty()) {
        printError(QStringLiteral("Cannot identify the signed-in account's home. Nothing was copied."));
        return 1;
    }
    if (loginHome == "/" || toSafe == loginHome || toSafe.startsWith(loginHome + '/') || loginHome.startsWith(toSafe + '/')) {
        printError(QStringLiteral("The destination overlaps the signed-in account's home. Nothing was copied."));
        return 1;
    }
    // A destination inside the source (or the reverse) would copy a tree into
    // itself, and in sync mode delete source files.
    if (toSafe == fromSafe || toSafe.startsWith(fromSafe + '/') || fromSafe.startsWith(toSafe + '/')) {
        printError(QStringLiteral("The source and destination folders overlap. Nothing was copied."));
        return 1;
    }
    const auto owner = toAccount ? std::optional {CopyOwner {toUid, toGid}} : std::nullopt;
    return static_cast<int>(copyProfile(fromSafe, toSafe, sync, owner));
}

// Set `values` (key, value pairs) in every section of the INI-style file `path`
// whose header is one of `sections`, preserving all other lines and comments.
// Within a matching section, the first uncommented "key=" line is rewritten and
// later duplicates are dropped; a missing key is added right after the header.
// If no matching section exists, sections.first() is appended with the values.
// The file must already exist; it is replaced atomically.
[[nodiscard]] bool setIniValues(const QString &path, const QStringList &sections,
                                const QList<QPair<QString, QString>> &values)
{
    QFile in(path);
    if (!in.open(QIODevice::ReadOnly | QIODevice::Text)) {
        printError(QStringLiteral("Cannot read %1").arg(path));
        return false;
    }
    const QByteArray contents = in.readAll();
    if (in.error() != QFileDevice::NoError) {
        printError(QStringLiteral("Cannot read %1").arg(path)); // never rewrite from a partial read
        return false;
    }
    in.close();
    QStringList lines = QString::fromUtf8(contents).split('\n');
    if (!lines.isEmpty() && lines.constLast().isEmpty()) {
        lines.removeLast(); // trailing newline; re-added on write
    }

    const auto isHeader = [](const QString &line) { return line.trimmed().startsWith('['); };
    const auto keyOf = [](const QString &line) -> QString {
        const QString t = line.trimmed();
        if (t.startsWith('#') || t.startsWith(';')) {
            return {};
        }
        const qsizetype eq = t.indexOf('=');
        return eq > 0 ? t.left(eq).trimmed() : QString();
    };

    bool foundSection = false;
    for (qsizetype i = 0; i < lines.size(); ++i) {
        if (!sections.contains(lines.at(i).trimmed())) {
            continue;
        }
        foundSection = true;
        const qsizetype header = i;
        QList<QPair<QString, QString>> missing;
        for (const auto &[key, value] : values) {
            bool set = false;
            for (qsizetype j = header + 1; j < lines.size() && !isHeader(lines.at(j));) {
                if (keyOf(lines.at(j)) == key) {
                    if (set) {
                        lines.removeAt(j); // duplicate would override the value set above
                        continue;
                    }
                    lines[j] = key + '=' + value;
                    set = true;
                }
                ++j;
            }
            if (!set) {
                missing.append({key, value});
            }
        }
        for (qsizetype k = 0; k < missing.size(); ++k) {
            lines.insert(header + 1 + k, missing.at(k).first + '=' + missing.at(k).second);
        }
        // Continue scanning after this section's header; inserted lines are
        // plain key=value lines, never headers.
        i = header;
    }
    if (!foundSection) {
        if (!lines.isEmpty() && !lines.constLast().trimmed().isEmpty()) {
            lines.append(QString());
        }
        lines.append(sections.constFirst());
        for (const auto &[key, value] : values) {
            lines.append(key + '=' + value);
        }
    }

    QSaveFile out(path);
    if (!out.open(QIODevice::WriteOnly | QIODevice::Text)
        || out.write((lines.join('\n') + '\n').toUtf8()) < 0 || !out.commit()) {
        printError(QStringLiteral("Cannot write %1").arg(path));
        return false;
    }
    return true;
}

// Read the value with the GUI's INI parser, including quoted strings. Update
// the Autologin section only when this file assigns it to the selected user.
[[nodiscard]] bool updateAutologinAccount(const QString &path, const QString &before, const QString &after)
{
    const auto user = readIniAutologin(path);
    if (!user) {
        printError(QStringLiteral("Cannot read autologin settings from %1.").arg(path));
        return false;
    }
    if (*user != before) {
        return true;
    }
    if (!setIniValues(path, {QStringLiteral("[Autologin]")}, {{QStringLiteral("User"), after}})) {
        return false;
    }
    const auto verified = readIniAutologin(path);
    if (!verified || verified->isNull() || *verified != after) {
        printError(QStringLiteral("Could not verify the autologin update in %1.").arg(path));
        return false;
    }
    return true;
}

// The autologin user SDDM will actually use, and the file that sets it. Parsed
// with QSettings exactly as the GUI reads it, so both always agree.
[[nodiscard]] std::optional<QString> sddmEffectiveUser(QString *source = nullptr)
{
    QString user;
    for (const QString &file : sddmConfFiles(false)) {
        const auto value = readIniAutologin(file);
        if (!value) {
            printError(QStringLiteral("Cannot read SDDM autologin settings from %1.").arg(file));
            return std::nullopt;
        }
        if (!value->isNull()) {
            user = *value;
            if (source) {
                *source = file;
            }
        }
    }
    return user;
}

// Create `path` (and its directory) as an empty 0644 file if it does not exist.
// An existing file, including one another tool creates meanwhile, is left as is.
[[nodiscard]] bool ensureConfigFile(const QString &path)
{
    if (QFileInfo::exists(path)) {
        return true;
    }
    QFile file(path);
    if (QDir().mkpath(QFileInfo(path).path()) && file.open(QIODevice::WriteOnly | QIODevice::NewOnly)) {
        if (file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ReadGroup
                                | QFileDevice::ReadOther)) {
            return true;
        }
    } else if (QFileInfo::exists(path)) {
        return true;
    }
    printError(QStringLiteral("Cannot create %1").arg(path));
    return false;
}

[[nodiscard]] bool setLightdmUser(const QString &section, const QString &user)
{
    QStringList headers {'[' + section + ']'};
    if (section == "Seat:*") {
        headers << QStringLiteral("[SeatDefaults]");
    }
    return setIniValues(LightdmConf, headers, {{QStringLiteral("autologin-user"), user}});
}

// Override only effective seat-section entries assigned to this account. This
// also covers vendor drop-ins and obsolete SeatDefaults without changing them.
[[nodiscard]] bool replaceLightdmUser(const QString &before, const QString &after)
{
    const auto config = readLightdmAutologin();
    if (!config) {
        printError(QStringLiteral("Cannot read the LightDM configuration."));
        return false;
    }
    const auto sections = config->users.keys(before);
    if (sections.isEmpty()) {
        return true;
    }
    if (!ensureConfigFile(LightdmConf)) {
        return false;
    }
    for (const QString &section : sections) {
        if (!setLightdmUser(section, after)) {
            return false;
        }
    }
    const auto updated = readLightdmAutologin();
    for (const QString &section : sections) {
        if (!updated || !updated->users.contains(section) || updated->users.value(section) != after) {
            printError(QStringLiteral("Could not verify the LightDM autologin override for [%1].").arg(section));
            return false;
        }
    }
    return true;
}

[[nodiscard]] bool replaceSddmUser(const QString &before, const QString &after)
{
    const auto original = sddmEffectiveUser();
    if (!original) {
        return false;
    }
    bool ok = true;
    for (const QString &path : sddmConfFiles(true)) {
        if (!updateAutologinAccount(path, before, after)) {
            ok = false;
        }
    }
    const QString expected = *original == before ? after : *original;
    if (ok && *original == before && sddmEffectiveUser() == before) {
        // A vendor drop-in still supplies the old account. The main file is
        // loaded last, so an explicit local override also works for disable.
        ok = ensureConfigFile(SddmConf)
            && setIniValues(SddmConf, {QStringLiteral("[Autologin]")}, {{QStringLiteral("User"), after}});
    }
    if (!ok || sddmEffectiveUser() != expected) {
        printError(QStringLiteral("Could not verify the SDDM autologin update."));
        return false;
    }
    return true;
}

[[nodiscard]] int opAutologinEnable(const QStringList &args)
{
    // <user> <kde-session> <default-session> <lightdm|sddm|plasmalogin>
    static const QStringList managers {QStringLiteral("lightdm"), QStringLiteral("sddm"),
                                       QStringLiteral("plasmalogin")};
    if ((args.size() != 4 && args.size() != 5) || !isUserName(args.at(0)) || !isSessionToken(args.at(1))
        || !isSessionToken(args.at(2)) || !managers.contains(args.at(3))
        || (args.size() == 5 && (args.at(3) != "lightdm" || !matchesPattern(args.at(4), QStringLiteral("[A-Za-z0-9_-]+"))))) {
        printError(QStringLiteral(
            "autologin-enable requires <user> <kde-session> <default-session> <lightdm|sddm|plasmalogin> [LightDM seat]"));
        return 1;
    }
    const QString user = args.at(0);
    const QString kdeSession = args.at(1);
    const QString defaultSession = args.at(2);
    const QString manager = args.at(3);

    // Only the running display manager (detected by the GUI) is configured:
    // editing a leftover config of another one would report success while the
    // active one still asks for a password. Its config is created if missing.
    if (manager == QLatin1String("lightdm")) {
        const QString seat = args.value(4, QStringLiteral("seat0"));
        auto config = readLightdmAutologin();
        if (!config) {
            printError(QStringLiteral("Cannot read the LightDM configuration."));
            return 1;
        }
        // Keep the shared default unless a seat-specific autologin assignment applies.
        const QString section = config->autologinSectionForSeat(seat) == "Seat:*" ? QStringLiteral("Seat:*")
                                                                                : QStringLiteral("Seat:") + seat;
        // LightDM applies matching globs in their original section order. If a
        // later shared rule would win, leave other seats' settings alone.
        if (!config->sections.contains(section)) {
            config->sections << section;
        }
        config->users.insert(section, user);
        if (config->userForSeat(seat) != user) {
            printError(QStringLiteral("A later LightDM seat rule overrides automatic login for %1.").arg(seat));
            return 1;
        }
        if (!ensureConfigFile(LightdmConf) || !setLightdmUser(section, user)) {
            return 1;
        }
        const auto verified = readLightdmAutologin();
        if (!verified || verified->userForSeat(seat) != user) {
            printError(QStringLiteral("Could not verify LightDM automatic login for %1.").arg(seat));
            return 1;
        }
        return 0;
    }
    if (manager == QLatin1String("sddm")) {
        // Without kde_settings.conf or sddm.conf, use sddm.conf: SDDM reads it
        // last, after every drop-in.
        QString sddm = sddmConfFile();
        if (sddm.isEmpty()) {
            sddm = SddmConf;
            if (!ensureConfigFile(sddm)) {
                return 1;
            }
        }
        QList<QPair<QString, QString>> values {{QStringLiteral("User"), user}};
        const QString session = sddm == SddmKdeConf ? kdeSession : defaultSession;
        if (!session.isEmpty()) {
            values.append({QStringLiteral("Session"), session});
        }
        if (!setIniValues(sddm, {QStringLiteral("[Autologin]")}, values)) {
            return 1;
        }
        QString source;
        if (sddmEffectiveUser(&source) != user) {
            printError(QStringLiteral("SDDM autologin is overridden by %1; autologin was not enabled").arg(source));
            return 1;
        }
        return 0;
    }
    if (!ensureConfigFile(PlasmaConf)) {
        return 1;
    }
    return setIniValues(PlasmaConf, {QStringLiteral("[Autologin]")}, {{QStringLiteral("User"), user}}) ? 0 : 1;
}

// Clear autologin only where it is set to exactly `user`; entries for other
// accounts are left untouched.
[[nodiscard]] int clearAutologinFor(const QString &user)
{
    int failed = 0;
    if (!replaceLightdmUser(user, QString())) {
        failed = 1;
    }
    if (!replaceSddmUser(user, QString())) {
        failed = 1;
    }
    if (QFileInfo::exists(PlasmaConf)) {
        failed |= !updateAutologinAccount(PlasmaConf, user, QString());
    }
    return failed != 0 ? 1 : 0;
}

[[nodiscard]] int opAutologinDisable(const QStringList &args)
{
    if (args.size() != 1 || !isUserName(args.constFirst())) {
        printError(QStringLiteral("autologin-disable requires one valid username"));
        return 1;
    }
    return clearAutologinFor(args.constFirst());
}

[[nodiscard]] int opAutologinRemoveUser(const QStringList &args)
{
    if (args.size() != 1 || !isUserName(args.constFirst())) {
        printError(QStringLiteral("autologin-remove-user requires one valid username"));
        return 1;
    }
    return clearAutologinFor(args.constFirst());
}

[[nodiscard]] int opAutologinRename(const QStringList &args)
{
    if (args.size() != 2 || !isUserName(args.at(0)) || !isUserName(args.at(1))) {
        printError(QStringLiteral("autologin-rename requires <old-user> <new-user>"));
        return 1;
    }
    const QString oldName = args.at(0);
    const QString newName = args.at(1);
    int failed = 0;
    if (!replaceLightdmUser(oldName, newName)) {
        failed = 1;
    }
    if (!replaceSddmUser(oldName, newName)) {
        failed = 1;
    }
    if (QFileInfo::exists(PlasmaConf)) {
        failed |= !updateAutologinAccount(PlasmaConf, oldName, newName);
    }
    return failed != 0 ? 1 : 0;
}
} // namespace

int main(int argc, char *argv[])
{
    QCoreApplication app(argc, argv);
    const QStringList args = app.arguments().mid(1);
    if (args.isEmpty()) {
        printError(QStringLiteral("Missing helper action"));
        return 1;
    }

    const QString action = args.constFirst();
    const QStringList rest = args.mid(1);

    if (action == QLatin1String("add-user")) {
        return opAddUser(rest);
    }
    if (action == QLatin1String("set-password")) {
        return opSetPassword(rest);
    }
    if (action == QLatin1String("group-add-member")) {
        return opGroupMember(rest, true);
    }
    if (action == QLatin1String("group-remove-member")) {
        return opGroupMember(rest, false);
    }
    if (action == QLatin1String("update-groups")) {
        return opUpdateGroups(rest);
    }
    if (action == QLatin1String("set-groups")) {
        return opSetGroups(rest);
    }
    if (action == QLatin1String("del-user")) {
        return opDelUser(rest);
    }
    if (action == QLatin1String("kill-user")) {
        return opKillUser(rest);
    }
    if (action == QLatin1String("add-group")) {
        return opAddGroup(rest);
    }
    if (action == QLatin1String("del-group")) {
        return opDelGroup(rest);
    }
    if (action == QLatin1String("rename-user")) {
        return opRenameUser(rest);
    }
    if (action == QLatin1String("remove-home-path")) {
        return opRemoveHomePath(rest);
    }
    if (action == QLatin1String("rewrite-home-paths")) {
        return opRewriteHomePaths(rest);
    }
    if (action == QLatin1String("clean-openoffice-locks")) {
        return opCleanOpenOfficeLocks(rest);
    }
    if (action == QLatin1String("rsync-copy")) {
        return opRsyncCopy(rest);
    }
    if (action == QLatin1String("autologin-enable")) {
        return opAutologinEnable(rest);
    }
    if (action == QLatin1String("autologin-disable")) {
        return opAutologinDisable(rest);
    }
    if (action == QLatin1String("autologin-remove-user")) {
        return opAutologinRemoveUser(rest);
    }
    if (action == QLatin1String("autologin-rename")) {
        return opAutologinRename(rest);
    }

    printError(QString("Unsupported helper action: %1").arg(action));
    return 1;
}
