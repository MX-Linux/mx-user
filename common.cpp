#include "common.h"

#include <QFile>
#include <QFileInfo>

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
