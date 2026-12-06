#include "common.h"

#include <QDir>
#include <QFile>
#include <QSettings>
#include <QTemporaryFile>
#include <QRegularExpression>
#include <QFileInfo>

#include <algorithm>
#include <utility>

#include <pwd.h>
#include <unistd.h>

// The account whose session this is; empty when it cannot be determined. The
// login UID the kernel recorded at login identifies it however the GUI was
// started (directly, or via sudo/pkexec, possibly as another account). Without
// one, a non-root launch is that account, and an elevated one falls back to the
// elevation tool's record of its caller. Root is never a valid answer.
QString currentLogname()
{
    const auto nameOf = [](uid_t uid) {
        const passwd *pw = uid != 0 ? getpwuid(uid) : nullptr;
        return pw ? QString::fromLocal8Bit(pw->pw_name) : QString();
    };
    QFile loginUidFile(QStringLiteral("/proc/self/loginuid"));
    if (loginUidFile.open(QIODevice::ReadOnly)) {
        bool ok = false;
        const uint uid = loginUidFile.readAll().trimmed().toUInt(&ok);
        if (ok && uid != static_cast<uint>(-1)) { // -1: no login UID recorded
            if (const QString name = nameOf(uid); !name.isEmpty()) {
                return name;
            }
        }
    }
    if (getuid() != 0) {
        return nameOf(getuid());
    }
    bool ok = false;
    const uint pkexecUid = qEnvironmentVariable("PKEXEC_UID").toUInt(&ok);
    if (ok) {
        return nameOf(pkexecUid);
    }
    const passwd *pw = getpwnam(qEnvironmentVariable("SUDO_USER").trimmed().toLocal8Bit().constData());
    return pw ? nameOf(pw->pw_uid) : QString();
}

QString canonicalAccountHome(const QString &name)
{
    const passwd *pw = getpwnam(name.toLocal8Bit().constData());
    return pw ? QFileInfo(QString::fromLocal8Bit(pw->pw_dir)).canonicalFilePath() : QString();
}

QString LightdmAutologin::autologinSectionForSeat(const QString &seat) const
{
    QString selected = QStringLiteral("Seat:*");
    for (const QString &section : sections) {
        if (section == "Seat:*" || !users.contains(section)) {
            continue;
        }
        // GLib seat patterns recognize only '*' and '?'. Other characters are literal.
        QString pattern = QRegularExpression::escape(section.mid(5));
        pattern.replace(QStringLiteral("\\*"), QStringLiteral(".*"));
        pattern.replace(QStringLiteral("\\?"), QStringLiteral("."));
        if (QRegularExpression(QRegularExpression::anchoredPattern(pattern)).match(seat).hasMatch()) {
            selected = section;
        }
    }
    return selected;
}

QString LightdmAutologin::userForSeat(const QString &seat) const
{
    return users.value(autologinSectionForSeat(seat));
}

std::optional<LightdmAutologin> readLightdmAutologin()
{
    QStringList files;
    for (const QString &path : {QStringLiteral("/usr/share/lightdm/lightdm.conf.d"),
                                QStringLiteral("/usr/local/share/lightdm/lightdm.conf.d"),
                                QStringLiteral("/etc/xdg/lightdm/lightdm.conf.d"),
                                QStringLiteral("/etc/lightdm/lightdm.conf.d")}) {
        const QDir dir(path);
        if (dir.exists() && !dir.isReadable()) {
            return std::nullopt;
        }
        auto names = dir.entryList({QStringLiteral("*.conf")}, QDir::Files | QDir::Hidden | QDir::CaseSensitive, QDir::Unsorted);
        std::sort(names.begin(), names.end(), [](const QString &a, const QString &b) {
            return QFile::encodeName(a) < QFile::encodeName(b);
        });
        for (const QString &name : std::as_const(names)) {
            files << dir.filePath(name);
        }
    }
    const QString mainFile = QStringLiteral("/etc/lightdm/lightdm.conf");
    if (QFileInfo::exists(mainFile)) {
        files << mainFile;
    }
    LightdmAutologin config;
    for (const QString &path : std::as_const(files)) {
        QFile file(path);
        if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
            return std::nullopt;
        }
        QString section;
        while (!file.atEnd()) {
            const QString line = QString::fromUtf8(file.readLine()).trimmed();
            if (line.startsWith('[') && line.endsWith(']')) {
                section = line.mid(1, line.size() - 2);
                if (section == "SeatDefaults") {
                    section = QStringLiteral("Seat:*");
                }
            } else if (section.startsWith("Seat:") && !line.startsWith('#') && !line.startsWith(';')) {
                const qsizetype eq = line.indexOf('=');
                if (eq <= 0) {
                    continue;
                }
                if (!config.sections.contains(section)) {
                    config.sections << section;
                }
                if (line.left(eq).trimmed() == "autologin-user") {
                    config.users.insert(section, line.mid(eq + 1).trimmed());
                }
            }
        }
        if (file.error() != QFileDevice::NoError) {
            return std::nullopt;
        }
    }
    return config;
}

std::optional<QString> readIniAutologin(const QString &path)
{
    // QSettings caches by filename, size and timestamp. Parse a private snapshot
    // to see same-size atomic replacements even on a coarse-timestamp filesystem.
    QFile input(path);
    if (!input.open(QIODevice::ReadOnly)) {
        return std::nullopt;
    }
    const QByteArray bytes = input.readAll();
    QTemporaryFile snapshot(QStringLiteral("/tmp/mx-user-autologin-XXXXXX.ini"));
    if (input.error() != QFileDevice::NoError || !snapshot.open() || snapshot.write(bytes) != bytes.size()
        || !snapshot.flush()) {
        return std::nullopt;
    }
    const QString name = snapshot.fileName();
    if (name.isEmpty()) {
        return std::nullopt;
    }
    QSettings settings(name, QSettings::IniFormat);
    const QVariant value = settings.value(QStringLiteral("Autologin/User"));
    if (settings.status() != QSettings::NoError) {
        return std::nullopt;
    }
    if (!value.isValid()) {
        return QString();
    }
    const QString user = value.toString();
    return user.isEmpty() ? QStringLiteral("") : user;
}

QString listedLoginShell(const QString &requested)
{
    const QFileInfo info(requested);
    if (!info.isFile() || !info.isExecutable()) {
        return {};
    }
    QFile shells(QStringLiteral("/etc/shells"));
    if (!shells.open(QIODevice::ReadOnly | QIODevice::Text)) {
        return requested;
    }
    const QString canonical = info.canonicalFilePath();
    QString alias;
    while (!shells.atEnd()) {
        const QString line = QString::fromUtf8(shells.readLine()).trimmed();
        if (line == requested) {
            return requested;
        }
        const bool binAlias = (line.startsWith("/bin/") || line.startsWith("/sbin/")) && requested == "/usr" + line;
        const bool usrAlias = (requested.startsWith("/bin/") || requested.startsWith("/sbin/")) && line == "/usr" + requested;
        if ((binAlias || usrAlias) && !canonical.isEmpty() && QFileInfo(line).canonicalFilePath() == canonical) {
            alias = line;
        }
    }
    return shells.error() == QFileDevice::NoError ? alias : QString();
}
