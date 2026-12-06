/*
   Copyright (C) 2003-2010 by Warren Woodford
   Copyright (C) 2014 by Timothy E. Harris
   for modifications applicable to the MX Linux project.

   Heavily modified by Adrian adrian@mxlinux.org

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

#include "mainwindow.h"
#include "profilecopy.h"
#include "about.h"
#include "common.h"
#include "passedit.h"

#include <QDebug>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QProcess>
#include <QRegularExpression>
#include <QScreen>
#include <QSet>
#include <QSignalBlocker>
#include <QStandardPaths>
#include <QTextEdit>

#include <optional>

#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>

#ifndef VERSION
#define VERSION "?.?.?.?"
#endif

MainWindow::MainWindow(QWidget *parent)
    : QDialog(parent)
{
    qDebug().noquote() << QCoreApplication::applicationName() << "version:" << VERSION;
    setupUi(this);
    setWindowFlags(Qt::Window); // For the close, min and max buttons
    setWindowIcon(QApplication::windowIcon());
    passUser = new PassEdit(userPasswordEdit, userPassword2Edit, 1, this);
    passChange = new PassEdit(lineEditChangePass, lineEditChangePassConf, 1, this);

    shell = new Cmd(this);
    displayManager = detectDisplayManager();
    tabWidget->blockSignals(true);
    tabWidget->setCurrentIndex(Tab::Administration);
    tabWidget->blockSignals(false);
    QSize savedSize = QDialog::size();
    restoreGeometry(settings.value("geometry").toByteArray());
    if (isMaximized()) { // If started maximized give option to resize to normal window size
        resize(savedSize);
        QRect screenGeometry = QApplication::primaryScreen()->geometry();
        int x = (screenGeometry.width() - width()) / 2;
        int y = (screenGeometry.height() - height()) / 2;
        move(x, y);
    }
    refresh();
    setConnections();
}

MainWindow::~MainWindow()
{
    settings.setValue("geometry", saveGeometry());
}

namespace
{

// The conventional uid of the "nobody" pseudo-account. lslogins -u only hides
// it because it lies above the default UID_MAX; exclude it explicitly so it
// stays hidden even if /etc/login.defs raises UID_MAX past it.
constexpr uid_t kNobodyUid = 65534;

struct UidRange
{
    uid_t min = 1000;
    uid_t max = 60000;
};

// Bounds for a "real" (non-system) account, matching the defaults that
// `lslogins -u`/adduser/useradd use unless /etc/login.defs overrides them.
// The file is read once and cached: it doesn't change over the process's
// lifetime.
const UidRange &uidRange()
{
    static const UidRange range = [] {
        UidRange result;
        QFile loginDefs(QStringLiteral("/etc/login.defs"));
        if (loginDefs.open(QIODevice::ReadOnly | QIODevice::Text)) {
            while (!loginDefs.atEnd()) {
                const QString line = QString::fromUtf8(loginDefs.readLine()).trimmed();
                const QStringList parts = line.split(QRegularExpression("\\s+"), Qt::SkipEmptyParts);
                if (parts.size() < 2) {
                    continue;
                }
                bool ok = false;
                const qlonglong value = parts.at(1).toLongLong(&ok);
                if (!ok || value < 0) {
                    continue;
                }
                if (parts.at(0) == QLatin1String("UID_MIN")) {
                    result.min = static_cast<uid_t>(value);
                } else if (parts.at(0) == QLatin1String("UID_MAX")) {
                    result.max = static_cast<uid_t>(value);
                }
            }
        }
        return result;
    }();
    return range;
}

// The autologin user SDDM will actually use. SDDM reads its configuration in
// this order, later values overriding earlier ones: the system drop-ins in
// /usr/lib/sddm/sddm.conf.d, the local drop-ins in /etc/sddm.conf.d (each
// directory's *.conf files in alphabetical order), then /etc/sddm.conf. The
// helper may write either /etc/sddm.conf.d/kde_settings.conf or /etc/sddm.conf,
// so reading a single file can disagree with what was just configured.
std::optional<QString> sddmAutologinUser()
{
    QStringList files;
    for (const QString &dirPath : {QStringLiteral("/usr/lib/sddm/sddm.conf.d"), QStringLiteral("/etc/sddm.conf.d")}) {
        const QDir dir(dirPath);
        const QStringList names = dir.entryList({QStringLiteral("*.conf")}, QDir::Files, QDir::Name);
        for (const QString &name : names) {
            files << dir.filePath(name);
        }
    }
    files << QStringLiteral("/etc/sddm.conf");

    QString user;
    for (const QString &file : std::as_const(files)) {
        if (!QFileInfo::exists(file)) {
            continue;
        }
        const auto value = readIniAutologin(file);
        if (!value) {
            return std::nullopt;
        }
        if (!value->isNull()) {
            user = *value;
        }
    }
    return user;
}

// The comm (executable) name of every running process, collected in a single
// /proc scan so callers checking several candidate names don't each pay for
// their own scan. Note this is an exact match on comm, unlike pgrep's
// unanchored substring/regex match — fine for the fixed daemon names we look
// for (lightdm/sddm/plasmalogin), which are never a strict substring match away
// from something else.
QSet<QByteArray> runningProcessNames()
{
    QSet<QByteArray> names;
    QDir proc(QStringLiteral("/proc"));
    const QStringList pids = proc.entryList(QDir::Dirs | QDir::NoDotAndDotDot);
    for (const QString &pid : pids) {
        bool isPid = false;
        pid.toInt(&isPid);
        if (!isPid) {
            continue;
        }
        QFile commFile(QStringLiteral("/proc/%1/comm").arg(pid));
        if (commFile.open(QIODevice::ReadOnly)) {
            names.insert(commFile.readAll().trimmed());
        }
    }
    return names;
}

// Whether `user` is listed as a supplementary member of `group`; empty when the
// group cannot be looked up, so the answer is unknown rather than "no".
std::optional<bool> isSupplementaryMember(const QString &user, const QString &group)
{
    const struct group *gr = getgrnam(group.toLocal8Bit().constData());
    if (!gr) {
        return std::nullopt;
    }
    const QByteArray name = user.toLocal8Bit();
    for (char **member = gr->gr_mem; member && *member; ++member) {
        if (name == *member) {
            return true;
        }
    }
    return false;
}

} // namespace

void MainWindow::refresh()
{
    setCursor(QCursor(Qt::ArrowCursor));
    syncProgressBar->setValue(0);

    switch (tabWidget->currentIndex()) {
    case Tab::Options:
        refreshOptions();
        buttonApply->setEnabled(false);
        break;
    case Tab::Copy:
        refreshCopy();
        buttonApply->setEnabled(true);
        break;
    case Tab::AddRemoveGroup:
        refreshGroups();
        buttonApply->setEnabled(false);
        break;
    case Tab::GroupMembership:
        refreshMembership();
        buttonApply->setEnabled(false);
        break;
    default:
        refreshAdd();
        refreshDelete();
        refreshChangePass();
        refreshRename();
        users.clear();
        {
            const UidRange &range = uidRange();
            setpwent();
            while (const passwd *pw = getpwent()) {
                if (pw->pw_uid >= range.min && pw->pw_uid <= range.max && pw->pw_uid != kNobodyUid) {
                    users << QString::fromLocal8Bit(pw->pw_name);
                }
            }
            endpwent();
        }
        users.sort();
        comboRenameUser->addItems(users);
        comboChangePass->addItems(users);
        comboDeleteUser->addItems(users);
        buttonApply->setEnabled(false);
        break;
    }
}

DisplayManager MainWindow::detectDisplayManager() const
{
    const QSet<QByteArray> running = runningProcessNames();
    if (running.contains("lightdm")) {
        return DisplayManager::Lightdm;
    }
    if (running.contains("sddm")) {
        return DisplayManager::Sddm;
    }
    if (running.contains("plasmalogin")) {
        return DisplayManager::Plasmalogin;
    }
    return DisplayManager::None;
}

void MainWindow::refreshOptions()
{
    const QSignalBlocker blocker(userComboBox);
    userComboBox->clear();
    userComboBox->addItems(users);
    // Load the autologin state of the preselected user (also resets the radios).
    userComboBox_activated(userComboBox->currentText());
    // Autologin options only make sense when a supported login manager is running.
    groupBox->setVisible(displayManager != DisplayManager::None);
}

void MainWindow::refreshCopy()
{
    fromUserComboBox->clear();
    fromUserComboBox->addItems(users);
    const QString logname = currentLogname();
    fromUserComboBox->setCurrentIndex(fromUserComboBox->findText(logname));
    copyRadioButton->setChecked(true);
    entireRadioButton->setChecked(true);
    QStringList items = users;
    items.removeAll(logname);
    items.removeAll(fromUserComboBox->currentText());
    items.sort();
    toUserComboBox->clear();
    toUserComboBox->addItems(items);
    if (items.isEmpty()) {
        toUserComboBox->addItem(QString());
    }
    toUserComboBox->addItem(tr("browse..."));
}

void MainWindow::refreshAdd()
{
    userNameEdit->clear();
    userPasswordEdit->clear();
    userPassword2Edit->clear();
    addUserBox->setEnabled(true);
    const QString adminGroup = adminGroupName();
    const QStringList extraGroups = defaultExtraGroups();
    const bool adminInDefaults = !adminGroup.isEmpty() && extraGroups.contains(adminGroup);
    checkSudoGroup->setVisible(!adminGroup.isEmpty());
    checkSudoGroup->setChecked(adminInDefaults);
    if (!adminGroup.isEmpty()) {
        checkSudoGroup->setText(tr("Add user to %1 group").arg(adminGroup));
    }
}

void MainWindow::refreshDelete()
{
    comboDeleteUser->clear();
    comboDeleteUser->addItem(tr("none"));
    deleteHomeCheckBox->setChecked(false);
    deleteUserBox->setEnabled(true);
}

void MainWindow::refreshChangePass()
{
    comboChangePass->clear();
    comboChangePass->addItem(tr("none"));
    changePasswordBox->setEnabled(true);
    comboChangePass->addItem(QStringLiteral("root"));
    lineEditChangePass->clear();
    lineEditChangePassConf->clear();
}

void MainWindow::refreshGroups()
{
    groupNameEdit->clear();
    addBox->setEnabled(true);
    deleteBox->setEnabled(true);
    buildListGroupsToRemove();
}

void MainWindow::refreshMembership()
{
    userComboMembership->clear();
    listGroups->clear();
    userComboMembership->addItems(users);
    buildListGroups();
}

void MainWindow::refreshRename()
{
    renameUserNameEdit->clear();
    comboRenameUser->clear();
    comboRenameUser->addItem(tr("none"));
    renameUserBox->setEnabled(true);
}

// Apply but do not close
void MainWindow::applyOptions()
{
    const QString user = userComboBox->currentText();
    QString home = user;
    if (user != QStringLiteral("root")) {
        home = QStringLiteral("/home/%1").arg(user);
    }

    if (checkGroups->isChecked() || checkMozilla->isChecked()) {
        QString msg = tr("The user configuration will be repaired. Please close all other applications now. When "
                         "finished, please logout or reboot. Are you sure you want to repair now?");
        if (checkMozilla->isChecked()) {
            msg.prepend(tr("The folder %1 will be deleted, with the Firefox profiles it contains (bookmarks, saved "
                           "passwords, history and extensions). No backup is made, and this cannot be undone.")
                            .arg(home + "/.mozilla")
                        + "\n\n");
        }
        int ans = QMessageBox::warning(this, windowTitle(), msg, QMessageBox::Yes, QMessageBox::No);
        if (ans != QMessageBox::Yes) {
            return;
        }
    }
    setCursor(QCursor(Qt::WaitCursor));

    // A refused elevation is already reported by Cmd (and the tab refreshed by
    // buttonApply_clicked); any other failure is shown with the helper's output.
    QString output;
    const auto reportFailure = [this, &output](const QString &title, const QString &message) {
        if (shell->elevationError()) {
            return;
        }
        QMessageBox::critical(this, title, output.isEmpty() ? message : message + "\n\n" + output);
    };

    // Restore groups
    if (checkGroups->isChecked() && user != QStringLiteral("root")) {
        // Only the list of existing group names is used here (listGroups'
        // memberships are for the Group Membership tab's user).
        buildListGroups();
        QStringList extra_groups_list = defaultExtraGroups();
        if (!groupNamesLoaded) {
            reportFailure(windowTitle(), tr("Could not read the system groups. Group membership was not restored."));
        } else if (extra_groups_list.isEmpty()) {
            checkGroups->setChecked(false);
            QMessageBox::information(this, windowTitle(),
                                     tr("No default extra groups are configured on this system."));
        } else {
            QStringList new_group_list;
            for (const QString &group : extra_groups_list) {
                if (!listGroups->findItems(group, Qt::MatchExactly).isEmpty()) {
                    new_group_list << group;
                }
            }
            // The admin group is a separate choice (see applyAdd) and is usually
            // not in EXTRA_GROUPS; restoring defaults must not take away admin
            // rights the user already has. If that membership cannot be read,
            // nothing is restored rather than risk removing it.
            const QString adminGroup = adminGroupName();
            std::optional<bool> keepAdmin = false;
            if (!adminGroup.isEmpty() && !new_group_list.contains(adminGroup)) {
                keepAdmin = isSupplementaryMember(user, adminGroup);
            }
            if (!keepAdmin) {
                reportFailure(windowTitle(), tr("Could not read the members of the %1 group. Group membership was "
                                                "not restored.")
                                                 .arg(adminGroup));
            } else {
                if (*keepAdmin) {
                    new_group_list << adminGroup;
                }
                if (shell->runHelper({"set-groups", user, new_group_list.join(',')}, &output)) {
                    checkGroups->setChecked(false);
                    QMessageBox::information(this, windowTitle(), tr("User group membership was restored."));
                } else {
                    reportFailure(windowTitle(), tr("Could not restore the user's group membership."));
                }
            }
        }
    }
    // Reset Mozilla configs
    if (checkMozilla->isChecked()) {
        if (shell->runHelper({"remove-home-path", user, home + "/.mozilla"}, &output)) {
            checkMozilla->setChecked(false);
            QMessageBox::information(this, windowTitle(), tr("Mozilla settings were reset."));
        } else {
            reportFailure(windowTitle(), tr("Could not reset the Mozilla settings."));
        }
    }
    // Only touch the display-manager config when the choice differs from the state
    // loaded for this user; applying an unrelated reset must not change autologin.
    if (radioAutologinNo->isChecked() && autologinLoaded) {
        if (shell->runHelper({"autologin-disable", user}, &output)) {
            autologinLoaded = false;
            QMessageBox::information(this, tr("Autologin options"),
                                     (tr("Autologin has been disabled for the '%1' account.").arg(user)));
        } else {
            reportFailure(tr("Autologin options"),
                          tr("Autologin could not be disabled for the '%1' account.").arg(user));
            loadAutologin(user);
        }
    } else if (radioAutologinYes->isChecked() && !autologinLoaded) {
        // The helper configures only the running display manager; supply the
        // desired session names so it can set them on the sddm config it chooses.
        QString manager;
        switch (displayManager) {
        case DisplayManager::Lightdm:
            manager = QStringLiteral("lightdm");
            break;
        case DisplayManager::Sddm:
            manager = QStringLiteral("sddm");
            break;
        case DisplayManager::Plasmalogin:
            manager = QStringLiteral("plasmalogin");
            break;
        case DisplayManager::None:
            break; // the autologin options are hidden
        }
        QString kdeSession;
        QString defaultSession;
        if (qEnvironmentVariable("XDG_CURRENT_DESKTOP") == QLatin1String("KDE")) {
            const QString sessionType = qEnvironmentVariable("XDG_SESSION_TYPE");
            if (sessionType == QLatin1String("wayland")) {
                kdeSession = QStringLiteral("plasma");
            } else if (sessionType == QLatin1String("x11")) {
                kdeSession = QStringLiteral("plasmax11");
            }
            defaultSession = QStringLiteral("plasma.desktop");
        }
        QStringList action {"autologin-enable", user, kdeSession, defaultSession, manager};
        if (displayManager == DisplayManager::Lightdm) {
            action << qEnvironmentVariable("XDG_SEAT", "seat0");
        }
        if (shell->runHelper(action, &output)) {
            autologinLoaded = true;
            QMessageBox::information(this, tr("Autologin options"),
                                     (tr("Autologin has been enabled for the '%1' account.").arg(user)));
        } else {
            reportFailure(tr("Autologin options"),
                          tr("Autologin could not be enabled for the '%1' account.").arg(user));
            loadAutologin(user);
        }
    }
    setCursor(QCursor(Qt::ArrowCursor));
    updateOptionsApply();
}

void MainWindow::applyDesktop()
{

    if (toUserComboBox->currentText().isEmpty()) {
        QMessageBox::information(
            this, windowTitle(),
            tr("You must specify a 'copy to' destination. You cannot copy to the desktop you are logged in to."));
        return;
    }
    if (toUserComboBox->currentText().contains('/') && isExcludedCopyDestination(toUserComboBox->currentText())) {
        QMessageBox::information(
            this, windowTitle(),
            tr("You cannot copy to the source desktop or the desktop you are logged in to."));
        return;
    }
    if (QMessageBox::Yes
        != QMessageBox::critical(
            this, windowTitle(),
            tr("Before copying, close all other applications. Be sure the copy to destination is large enough to "
               "contain the files you are copying. Copying between desktops may overwrite or delete your files or "
               "preferences on the destination desktop. Are you sure you want to proceed?"),
            QMessageBox::Yes, QMessageBox::No)) {
        return;
    }

    QString fromDir = QStringLiteral("/home/%1").arg(fromUserComboBox->currentText());
    QString toDir = QStringLiteral("/home/%1").arg(toUserComboBox->currentText());
    if (toUserComboBox->currentText().contains('/')) { // If a directory rather than a user name
        toDir = toUserComboBox->currentText();
    }
    if (docsRadioButton->isChecked()) {
        fromDir.append("/Documents");
        toDir.append("/Documents");
    } else if (mozillaRadioButton->isChecked()) {
        fromDir.append("/.mozilla");
        toDir.append("/.mozilla");
    } else if (sharedRadioButton->isChecked()) {
        fromDir.append("/Shared");
        toDir.append("/Shared");
    }
    fromDir.append('/');

    // Snapshot the operation now so the post-copy follow-ups in syncDone act on
    // exactly what was copied, independent of any later change to the controls.
    CopyJob job;
    job.fromUser = fromUserComboBox->currentText();
    job.toUser = toUserComboBox->currentText();
    job.fromDir = fromDir;
    job.toDir = toDir;
    job.toIsDir = toUserComboBox->currentText().contains('/');
    job.entire = entireRadioButton->isChecked();
    job.rewritePaths = entireRadioButton->isChecked() || mozillaRadioButton->isChecked();
    job.sync = syncRadioButton->isChecked();

    setCursor(QCursor(Qt::WaitCursor));
    if (syncRadioButton->isChecked()) {
        syncStatusEdit->setText(tr("Synchronizing desktop..."));
    } else {
        syncStatusEdit->setText(tr("Copying desktop..."));
    }
    for (int tab = 0; tab < Tab::MAX; ++tab) {
        if (tab == Tab::Copy) {
            continue;
        }
        tabWidget->setTabEnabled(tab, false);
    }
    const auto conn = connect(shell, &Cmd::outputAvailable, this, [this](const QString &out) {
        QRegularExpression regex("\\b(\\d+)%");
        QRegularExpressionMatch match = regex.match(out);
        if (match.hasMatch()) {
            bool ok = false;
            int percent = match.captured(1).toInt(&ok);
            if (ok && percent > syncProgressBar->value()) {
                syncProgressBar->setValue(percent);
            }
        }
    });
    // For a copy into an account, the helper confines the destination to that
    // account's home and gives it ownership of everything it writes.
    QStringList copyArgs {"rsync-copy", job.fromUser, fromDir, toDir, job.sync ? "sync" : "copy"};
    if (!job.toIsDir) {
        copyArgs << job.toUser;
    }
    copyArgs << (job.entire ? "--home" : "--folder");
    syncDone(shell->runHelper(copyArgs), job);
    disconnect(conn);
    for (int tab = 0; tab < Tab::MAX; ++tab) {
        tabWidget->setTabEnabled(tab, true);
    }
}

void MainWindow::applyAdd()
{
    // Validate data before proceeding, see if username is reasonable length
    if (userNameEdit->text().length() < 2) {
        QMessageBox::critical(this, windowTitle(),
                              tr("The user name needs to be at least 2 characters long. Please select a longer "
                                 "name before proceeding."));
        return;
    } else if (!userNameEdit->text().contains(QRegularExpression("^[A-Za-z_][A-Za-z0-9_-]*[$]?$"))) {
        QMessageBox::critical(this, windowTitle(),
                              tr("The user name cannot contain special characters or spaces.\n"
                                 "Please choose another name before proceeding."));
        return;
    }
    // Check that user name is not already used
    if (getpwnam(userNameEdit->text().toLocal8Bit().constData()) != nullptr) {
        QMessageBox::critical(this, windowTitle(), tr("Sorry, this name is in use. Please enter a different name."));
        return;
    }
    if (!passUser->confirmed()) {
        QMessageBox::critical(this, windowTitle(), tr("Password entries do not match. Please try again."));
        return;
    }
    if (!passUser->lengthOK()) {
        QMessageBox::critical(this, windowTitle(),
                              tr("The password cannot be empty. Please enter a password before proceeding."));
        return;
    }

    const QString adminGroup = adminGroupName();
    QStringList extraGroups = defaultExtraGroups();
    if (!adminGroup.isEmpty()) {
        if (checkSudoGroup->isChecked() && !extraGroups.contains(adminGroup)) {
            extraGroups << adminGroup;
        } else if (!checkSudoGroup->isChecked()) {
            extraGroups.removeAll(adminGroup);
        }
    }

    const QString dshell = defaultShellPath();
    const bool hasAdduser = commandExists("adduser");
    const bool hasUseradd = commandExists("useradd");
    if (!hasAdduser && !hasUseradd) {
        QMessageBox::critical(this, windowTitle(),
                              tr("No suitable user management tools found (adduser or useradd)."));
        return;
    }

    // adduser/useradd reuse a home directory that already exists (e.g. left
    // behind when a user was deleted without removing it); a rollback below
    // must never delete such a directory. Only a definite "not found" counts as
    // absent; any other lookup error (e.g. no access to /home) keeps the home.
    const QString expectedHome = QStringLiteral("/home/%1").arg(userNameEdit->text());
    struct stat homeStat {};
    const bool homeAbsent = ::lstat(QFile::encodeName(expectedHome).constData(), &homeStat) != 0 && errno == ENOENT;

    // The helper picks adduser/useradd, detects its option spelling, and applies
    // the groups; extra groups are only used by the useradd path, matching the
    // adduser path's reliance on the system EXTRA_GROUPS configuration.
    const bool success = shell->runHelper({"add-user", userNameEdit->text(), dshell, extraGroups.join(',')});

    if (!success) {
        if (!shell->elevationError()) {
            QMessageBox::critical(this, windowTitle(), tr("Failed to add the user.") + shell->toolErrorDetail());
        }
        return;
    }

    QString userNameArg = userNameEdit->text();
    const QByteArray passwordInput = userPasswordEdit->text().toUtf8() + '\n' + userPasswordEdit->text().toUtf8() + '\n';
    if (shell->runHelper({"set-password", userNameArg}, nullptr, &passwordInput, QuietMode::Yes)) {
        // Make the admin group match the checkbox, then confirm it does: the
        // system defaults may already have granted it, and when they have not,
        // this call is what grants it. An unknown membership (group lookup
        // failed) is treated as needing the change, and then reported as
        // unverified.
        const bool wantAdmin = checkSudoGroup->isChecked();
        std::optional<bool> isAdmin = wantAdmin;
        if (!adminGroup.isEmpty()) {
            if (isSupplementaryMember(userNameArg, adminGroup) != wantAdmin) {
                shell->runHelper({wantAdmin ? "group-add-member" : "group-remove-member", userNameArg, adminGroup},
                                 nullptr, nullptr, QuietMode::Yes);
            }
            isAdmin = isSupplementaryMember(userNameArg, adminGroup);
        }
        if (!isAdmin) {
            QMessageBox::warning(this, windowTitle(),
                                 tr("The user was added, but its membership in the %1 group could not be verified.")
                                     .arg(adminGroup) + shell->toolErrorDetail());
        } else if (*isAdmin != wantAdmin) {
            QMessageBox::warning(this, windowTitle(),
                                 (wantAdmin ? tr("The user was added, but could not be added to the %1 group.")
                                                 .arg(adminGroup)
                                           : tr("The user was added, but could not be removed from the %1 group.")
                                                 .arg(adminGroup)) + shell->toolErrorDetail());
        } else {
            QMessageBox::information(this, windowTitle(), tr("The user was added ok."));
        }
        refresh();
    } else {
        // The account already exists, but without a usable password. Remove the
        // account this call just created so the user can simply try again; if
        // that is not possible (e.g. elevation was refused), say what was left.
        // Its home is removed only if this call created it.
        const QString passwordDetail = shell->toolErrorDetail();
        QStringList delUserArgs {"del-user", userNameArg};
        const passwd *pw = getpwnam(userNameArg.toLocal8Bit().constData());
        if (homeAbsent && pw && QString::fromLocal8Bit(pw->pw_dir) == expectedHome) {
            delUserArgs << "--remove-home";
        }
        const bool removed
            = !shell->elevationError() && shell->runHelper(delUserArgs, nullptr, nullptr, QuietMode::Yes);
        if (removed) {
            QMessageBox::critical(this, windowTitle(), tr("Failed to add the user.") + passwordDetail);
        } else {
            QMessageBox::critical(this, windowTitle(),
                                  tr("The user %1 was created, but its password could not be set. "
                                     "Set a password for it or delete it on the Administration tab.")
                                      .arg(userNameArg) + passwordDetail + (shell->elevationError() ? QString() : shell->toolErrorDetail()));
        }
        refresh();
    }
}

// Change user password
void MainWindow::applyChangePass()
{
    if (comboChangePass->currentIndex() <= 0) {
        return;
    }
    if (!passChange->confirmed()) {
        QMessageBox::critical(this, windowTitle(), tr("Password entries do not match. Please try again."));
        return;
    }
    if (!passChange->lengthOK()) {
        QMessageBox::critical(this, windowTitle(),
                              tr("The password cannot be empty. Please enter a password before proceeding."));
        return;
    }

    const QByteArray passwordInput
        = lineEditChangePass->text().toUtf8() + '\n' + lineEditChangePass->text().toUtf8() + '\n';
    if (shell->runHelper({"set-password", comboChangePass->currentText()}, nullptr, &passwordInput, QuietMode::Yes)) {
        QMessageBox::information(this, windowTitle(), tr("Password successfully changed."));
        refresh();
    } else if (!shell->elevationError()) {
        QMessageBox::critical(this, windowTitle(), tr("Failed to change password.") + shell->toolErrorDetail());
    }
}

void MainWindow::applyDelete()
{
    if (comboDeleteUser->currentIndex() <= 0) {
        return;
    }
    const QString logname = currentLogname();
    if (logname.isEmpty()) {
        QMessageBox::critical(this, windowTitle(),
                              tr("Could not determine which account is logged in, so users cannot be deleted."));
        return;
    }
    if (logname == comboDeleteUser->currentText()) {
        QMessageBox::critical(
            this, windowTitle(),
            tr("The selected user name is currently in use.") + "\n\n"
                + tr("To delete this user, please log out and log back in using another user account."));
        refresh();
        return;
    }

    QString msg = tr("This action cannot be undone. Are you sure you want to delete user %1?")
                      .arg(comboDeleteUser->currentText());
    if (QMessageBox::Yes == QMessageBox::warning(this, windowTitle(), msg, QMessageBox::Yes, QMessageBox::No)) {
        const QString username = comboDeleteUser->currentText();
        const bool hasDeluser = commandExists("deluser");
        const bool hasUserdel = commandExists("userdel");
        if (!hasDeluser && !hasUserdel) {
            QMessageBox::critical(this, windowTitle(),
                                  tr("No suitable user removal tools found (deluser or userdel)."));
            return;
        }

        if (deleteHomeCheckBox->isChecked()) {
            shell->runHelper({"kill-user", username}, nullptr, nullptr, QuietMode::Yes);
        }

        QStringList delUserArgs {"del-user", username};
        if (deleteHomeCheckBox->isChecked()) {
            delUserArgs << "--remove-home";
        }
        const bool deleted = shell->runHelper(delUserArgs);
        if (deleted) {
            QString cleanupOutput;
            if (shell->runHelper({"autologin-remove-user", username}, &cleanupOutput)) {
                QMessageBox::information(this, windowTitle(), tr("The user has been deleted."));
            } else {
                // The account is gone either way; say what was left behind.
                const QString msg
                    = tr("The user has been deleted, but automatic login for %1 could not be removed from the "
                         "display manager configuration.")
                          .arg(username);
                QMessageBox::warning(this, windowTitle(),
                                     cleanupOutput.isEmpty() ? msg : msg + "\n\n" + cleanupOutput);
            }
        } else if (!shell->elevationError()) {
            QMessageBox::critical(this, windowTitle(), tr("Failed to delete the user.") + shell->toolErrorDetail());
        }
        refresh();
    }
}

void MainWindow::applyGroup()
{
    // Checks if adding or removing groups
    if (addBox->isEnabled()) {
        // validate data before proceeding
        // see if groupname is reasonable length
        if (groupNameEdit->text().length() < 2) {
            QMessageBox::critical(this, windowTitle(),
                                  tr("The group name needs to be at least 2 characters long. Please select a longer "
                                     "name before proceeding."));
            return;
        } else if (!groupNameEdit->text().contains(QRegularExpression("^[a-z_][a-z0-9_-]*[$]?$"))) {
            QMessageBox::critical(this, windowTitle(),
                                  tr("The group name needs to be lower case and it \n"
                                     "cannot contain special characters or spaces.\n"
                                     "Please choose another name before proceeding."));
            return;
        }
        // Check that group name is not already used
        if (getgrnam(groupNameEdit->text().toLocal8Bit().constData()) != nullptr) {
            QMessageBox::critical(this, windowTitle(),
                                  tr("Sorry, that group name already exists. Please enter a different name."));
            return;
        }
        const bool hasAddgroup = commandExists("addgroup");
        const bool hasGroupadd = commandExists("groupadd");
        if (!hasAddgroup && !hasGroupadd) {
            QMessageBox::critical(this, windowTitle(),
                                  tr("No suitable group creation tools found (addgroup or groupadd)."));
            return;
        }
        // Run the group-creation command via the helper
        const QString scope = checkGroupUserLevel->checkState() == Qt::Checked ? QStringLiteral("user")
                                                                               : QStringLiteral("system");
        if (shell->runHelper({"add-group", groupNameEdit->text(), scope})) {
            QMessageBox::information(this, windowTitle(), tr("The system group was added ok."));
        } else if (!shell->elevationError()) {
            QMessageBox::critical(this, windowTitle(), tr("Failed to add the system group.") + shell->toolErrorDetail());
        }
    } else { // Deleting group if addBox disabled
        QStringList groups;
        for (int i = 0; i < listGroupsToRemove->count(); ++i) {
            auto *item = listGroupsToRemove->item(i);
            if (item && item->checkState() == Qt::Checked) {
                groups << item->text();
            }
        }
        if (groups.isEmpty()) {
            refresh();
            return;
        }
        QString msg
            = groups.count() == 1
                  ? tr("This action cannot be undone. Are you sure you want to delete group %1?").arg(groups.at(0))
                  : tr("This action cannot be undone. Are you sure you want to delete the following groups: %1?")
                        .arg(groups.join(' '));
        int ans = QMessageBox::warning(this, windowTitle(), msg, QMessageBox::Yes, QMessageBox::No);
        if (ans == QMessageBox::Yes) {
            const bool hasDelgroup = commandExists("delgroup");
            const bool hasGroupdel = commandExists("groupdel");
            if (!hasDelgroup && !hasGroupdel) {
                QMessageBox::critical(this, windowTitle(),
                                      tr("No suitable group removal tools found (delgroup or groupdel)."));
                return;
            }
            auto it = std::find_if(groups.cbegin(), groups.cend(),
                                   [&](const auto &group) { return !shell->runHelper({"del-group", group}); });
            if (it != groups.cend()) {
                const auto &group = *it;
                if (!shell->elevationError()) {
                    QMessageBox::critical(this, windowTitle(),
                                          tr("Failed to delete the group.") + '\n' + tr("Group: %1").arg(group) + shell->toolErrorDetail());
                }
                refresh();
                return;
            }
            msg = groups.count() == 1 ? tr("The group has been deleted.") : tr("The groups have been deleted.");
            QMessageBox::information(this, windowTitle(), msg);
        }
    }
    refresh();
}

void MainWindow::applyMembership()
{
    if (!membershipLoaded) {
        return; // never replace the memberships with a list that was not fully read
    }
    const QString user = userComboMembership->currentText();
    QStringList additions, removals;
    for (int i = 0; i < listGroups->count(); ++i) {
        const auto *item = listGroups->item(i);
        if (!item->flags().testFlag(Qt::ItemIsUserCheckable)) {
            continue;
        }
        const bool selected = item->checkState() == Qt::Checked;
        if (selected != item->data(Qt::UserRole).toBool()) {
            (selected ? additions : removals).append(item->text());
        }
    }
    if (additions.isEmpty() && removals.isEmpty()) {
        buttonApply->setEnabled(false);
        return;
    }
    QString output;
    const bool success = shell->runHelper({"update-groups", user, removals.join(','), additions.join(',')}, &output);
    buildListGroups();
    buttonApply->setEnabled(false);
    if (success) {
        QMessageBox::information(this, windowTitle(), tr("The changes have been applied."));
    } else if (!shell->elevationError()) {
        QMessageBox::warning(this, windowTitle(), tr("Some group changes could not be applied.") + "\n" + output);
    }
}

void MainWindow::applyRename()
{
    if (comboRenameUser->currentIndex() <= 0) {
        return;
    }
    const QString old_name = comboRenameUser->currentText();
    const QString new_name = renameUserNameEdit->text();

    // Validate data before proceeding
    // Check if selected user is in use
    const QString logname = currentLogname();
    if (logname.isEmpty()) {
        QMessageBox::critical(this, windowTitle(),
                              tr("Could not determine which account is logged in, so users cannot be renamed."));
        return;
    }
    if (logname == old_name) {
        QMessageBox::critical(
            this, windowTitle(),
            tr("The selected user name is currently in use.") + "\n\n"
                + tr("To rename this user, please log out and log back in using another user account."));
        refresh();
        return;
    }

    // See if username is reasonable length
    if (new_name.length() < 2) {
        QMessageBox::critical(this, windowTitle(),
                              tr("The user name needs to be at least 2 characters long. Please select a longer "
                                 "name before proceeding."));
        return;
    } else if (!new_name.contains(QRegularExpression("^[A-Za-z_][A-Za-z0-9_-]*[$]?$"))) {
        QMessageBox::critical(this, windowTitle(),
                              tr("The user name cannot contain special characters or spaces.\n"
                                 "Please choose another name before proceeding."));
        return;
    }
    if (getpwnam(new_name.toLocal8Bit().constData()) != nullptr) {
        QMessageBox::critical(this, windowTitle(),
                              tr("Sorry, this name already exists on your system. Please enter a different name."));
        return;
    }

    // Rename the user. The helper relocates the home directory, updates the
    // GECOS/full-name field, renames the personal group, and rewrites "home/<old>"
    // references inside the (new) home directory.
    QString output;
    const bool success = shell->runHelper({"rename-user", old_name, new_name}, &output);
    const bool partial = !success && !shell->elevationError() && shell->exitStatus() == QProcess::NormalExit
        && shell->exitCode() == RenamePartiallyCompleted;
    if (!success && !partial) {
        if (!shell->elevationError()) {
            QMessageBox::critical(this, windowTitle(), output.isEmpty() ? tr("Failed to rename the user.") : output);
        }
        return;
    }

    QStringList problems;
    if (partial) {
        problems << output;
    }
    QString cleanupOutput;
    if (!shell->runHelper({"autologin-rename", old_name, new_name}, &cleanupOutput)) {
        problems << tr("Automatic login could not be updated from %1 to %2.").arg(old_name, new_name);
        if (!cleanupOutput.isEmpty()) {
            problems << cleanupOutput;
        }
    }
    const QString message = tr("The user was renamed.");
    if (problems.isEmpty()) {
        QMessageBox::information(this, windowTitle(), message);
    } else {
        QMessageBox::warning(this, windowTitle(), message + "\n\n" + problems.join('\n'));
    }
    refresh();
}

void MainWindow::syncDone(bool success, const CopyJob &job)
{
    // Captured before any follow-up helper call replaces the output buffer.
    const QString failureOutput = success ? QString() : shell->readAllOutput();
    const bool reportCopyProblem = !success && !shell->elevationError();
    const bool helperReturned = reportCopyProblem && shell->exitStatus() == QProcess::NormalExit;
    const bool sourceChanged = helperReturned && shell->exitCode() == static_cast<int>(ProfileCopyResult::SourceChanged);
    const bool metadataWarning = helperReturned && job.toIsDir
        && shell->exitCode() == static_cast<int>(ProfileCopyResult::MetadataWarning);
    // A browsed directory is not a managed home: there is nothing to fix up.
    // Ownership of a copy into an account was already set during the transfer.
    if ((success || sourceChanged) && !job.toIsDir) {
        // Fix "home/<from>" references for entire-home or .mozilla copies, only in
        // the files that came from the source.
        if (job.rewritePaths) {
            QString rewriteOutput;
            if (!shell->runHelper({"rewrite-home-paths", job.toUser, job.toDir, job.fromUser, job.toUser, job.fromDir},
                                  &rewriteOutput)
                && !shell->elevationError()) {
                // The copy itself succeeded; only the path fix-up did not.
                const QString msg = tr("The files were copied, but references to /home/%1 in them could not be "
                                       "changed to /home/%2.")
                                        .arg(job.fromUser, job.toUser);
                QMessageBox::warning(this, windowTitle(),
                                     rewriteOutput.isEmpty() ? msg : msg + "\n\n" + rewriteOutput);
            }
        }

        if (job.entire) {
            shell->runHelper({"remove-home-path", job.toUser, job.toDir + "/.recently-used"});
            shell->runHelper({"clean-openoffice-locks", job.toUser, job.toDir}, nullptr, nullptr, QuietMode::Yes);
        }
    }
    if (sourceChanged) {
        syncStatusEdit->setText(job.sync ? tr("Synchronization completed with warnings.") : tr("Copy completed with warnings."));
    } else if (metadataWarning) {
        syncStatusEdit->setText(job.sync ? tr("Synchronization completed with metadata warnings.")
                                         : tr("Copy completed with metadata warnings."));
    } else if (success) {
        syncStatusEdit->setText(job.sync ? tr("Synchronizing desktop...ok") : tr("Copying desktop...ok"));
    } else {
        syncStatusEdit->setText(job.sync ? tr("Synchronizing desktop...failed") : tr("Copying desktop...failed"));
    }
    syncProgressBar->setValue(syncProgressBar->maximum());
    setCursor(QCursor(Qt::ArrowCursor));
    if (reportCopyProblem) {
        // Show why the helper refused or the transfer failed: the last line of its
        // output (earlier lines are progress updates).
        const QStringList lines = failureOutput.split(QRegularExpression("[\\r\\n]+"), Qt::SkipEmptyParts);
        if (sourceChanged || metadataWarning) {
            QString msg = sourceChanged ? tr("Some source entries changed or disappeared and were skipped.")
                                        : tr("The files were transferred, but some ownership, permissions or timestamps could not be preserved.");
            if (!lines.isEmpty()) {
                msg += "\n\n" + lines.constLast().trimmed();
            }
            QMessageBox::warning(this, windowTitle(), msg);
        } else {
            QMessageBox::critical(this, windowTitle(), lines.isEmpty() ? tr("The copy failed.") : lines.constLast().trimmed());
        }
    }
}

void MainWindow::keyPressEvent(QKeyEvent *event)
{
    if (event->key() == Qt::Key_Escape) {
        closeApp();
    } else {
        // Defer every other key to QDialog so standard handling (e.g. Enter
        // activating the default button) is not swallowed.
        QDialog::keyPressEvent(event);
    }
}

// All close paths (Cancel button, Escape, and the window-manager [X]) funnel
// through close() -> closeEvent(), so the "process not done" confirmation is
// applied consistently and the window can never be torn down silently.
void MainWindow::closeEvent(QCloseEvent *event)
{
    if (shell->state() != QProcess::NotRunning) {
        setCursor(QCursor(Qt::ArrowCursor));
        if (QMessageBox::Yes
            != QMessageBox::question(this, tr("Confirmation"),
                                     tr("Process not done. Are you sure you want to quit the application?"),
                                     QMessageBox::Yes | QMessageBox::No)) {
            setCursor(QCursor(Qt::WaitCursor));
            event->ignore();
            return;
        }
    }
    event->accept();
}

void MainWindow::closeApp()
{
    close();
}

void MainWindow::setConnections()
{
    connect(buttonAbout, &QPushButton::clicked, this, &MainWindow::buttonAbout_clicked);
    connect(buttonApply, &QPushButton::clicked, this, &MainWindow::buttonApply_clicked);
    connect(buttonCancel, &QPushButton::clicked, this, &MainWindow::buttonCancel_clicked);
    connect(buttonHelp, &QPushButton::clicked, this, &MainWindow::buttonHelp_clicked);
#if QT_VERSION >= QT_VERSION_CHECK(6, 7, 0)
    connect(checkGroups, &QCheckBox::checkStateChanged, this, &MainWindow::checkGroups_stateChanged);
    connect(checkMozilla, &QCheckBox::checkStateChanged, this, &MainWindow::checkMozilla_stateChanged);
#else
    connect(checkGroups, &QCheckBox::stateChanged, this, [this](int state) {
        checkGroups_stateChanged(static_cast<Qt::CheckState>(state));
    });
    connect(checkMozilla, &QCheckBox::stateChanged, this, [this](int state) {
        checkMozilla_stateChanged(static_cast<Qt::CheckState>(state));
    });
#endif
    connect(comboChangePass, &QComboBox::textActivated, this, &MainWindow::comboChangePass_activated);
    connect(comboDeleteUser, &QComboBox::textActivated, this, &MainWindow::comboDeleteUser_activated);
    connect(comboRenameUser, &QComboBox::textActivated, this, &MainWindow::comboRenameUser_activated);
    connect(copyRadioButton, &QRadioButton::clicked, this, &MainWindow::copyRadioButton_clicked);
    connect(docsRadioButton, &QRadioButton::clicked, this, &MainWindow::docsRadioButton_clicked);
    connect(entireRadioButton, &QRadioButton::clicked, this, &MainWindow::entireRadioButton_clicked);
    connect(fromUserComboBox, &QComboBox::textActivated, this, &MainWindow::fromUserComboBox_activated);
    connect(groupNameEdit, &QLineEdit::textEdited, this, &MainWindow::groupNameEdit_textEdited);
    connect(listGroups, &QListWidget::itemChanged, this, [this] {
        bool changed = false;
        for (int i = 0; membershipLoaded && !changed && i < listGroups->count(); ++i) {
            const auto *item = listGroups->item(i);
            changed = item->flags().testFlag(Qt::ItemIsUserCheckable)
                && (item->checkState() == Qt::Checked) != item->data(Qt::UserRole).toBool();
        }
        buttonApply->setEnabled(changed);
    });
    connect(mozillaRadioButton, &QRadioButton::clicked, this, &MainWindow::mozillaRadioButton_clicked);
    connect(radioAutologinNo, &QRadioButton::clicked, this, &MainWindow::radioAutologinNo_clicked);
    connect(radioAutologinYes, &QRadioButton::clicked, this, &MainWindow::radioAutologinYes_clicked);
    connect(sharedRadioButton, &QRadioButton::clicked, this, &MainWindow::sharedRadioButton_clicked);
    connect(syncRadioButton, &QRadioButton::clicked, this, &MainWindow::syncRadioButton_clicked);
    connect(tabWidget, &QTabWidget::currentChanged, this, &MainWindow::tabWidget_currentChanged);
    connect(toUserComboBox, &QComboBox::textActivated, this, &MainWindow::toUserComboBox_activated);
    connect(userComboBox, &QComboBox::currentTextChanged, this, &MainWindow::userComboBox_activated);
    connect(userComboMembership, &QComboBox::textActivated, this, &MainWindow::userComboMembership_activated);
    connect(userNameEdit, &QLineEdit::textEdited, this, &MainWindow::userNameEdit_textEdited);
}

void MainWindow::fromUserComboBox_activated(const QString & /*unused*/)
{
    buttonApply->setEnabled(true);
    syncProgressBar->setValue(0);
    QStringList items = users;
    const QString logname = currentLogname();
    items.removeAll(logname);
    items.removeAll(fromUserComboBox->currentText());
    items.sort();
    toUserComboBox->clear();
    toUserComboBox->addItems(items);
    if (items.isEmpty()) {
        toUserComboBox->addItem(QString());
    }
    toUserComboBox->addItem(tr("browse..."));
}

void MainWindow::userComboBox_activated(const QString &user)
{
    checkGroups->setChecked(false);
    checkGroups->setEnabled(!user.isEmpty() && user != "root");
    checkMozilla->setChecked(false);
    buttonApply->setDisabled(true);
    loadAutologin(user);
}

void MainWindow::loadAutologin(const QString &user)
{
    radioAutologinNo->setAutoExclusive(false);
    radioAutologinNo->setChecked(false);
    radioAutologinNo->setAutoExclusive(true);
    radioAutologinYes->setAutoExclusive(false);
    radioAutologinYes->setChecked(false);
    radioAutologinYes->setAutoExclusive(true);
    autologinLoaded = false;
    if (user.isEmpty()) {
        return;
    }
    bool autologin = false;
    switch (displayManager) {
    case DisplayManager::Lightdm: {
        const auto config = readLightdmAutologin();
        groupBox->setEnabled(config.has_value());
        if (!config) {
            groupBox->setToolTip(tr("Cannot read the LightDM configuration."));
            return;
        }
        groupBox->setToolTip(QString());
        autologin = config->userForSeat(qEnvironmentVariable("XDG_SEAT", "seat0")) == user;
        break;
    }
    case DisplayManager::Sddm:
    case DisplayManager::Plasmalogin: {
        const QString path = QStringLiteral("/etc/plasmalogin.conf.d/autologin.conf");
        const auto value = displayManager == DisplayManager::Sddm ? sddmAutologinUser()
            : QFileInfo::exists(path) ? readIniAutologin(path) : std::optional<QString>(QString());
        groupBox->setEnabled(value.has_value());
        if (!value) {
            groupBox->setToolTip(tr("Cannot read the automatic login settings."));
            return;
        }
        groupBox->setToolTip(QString());
        autologin = *value == user;
        break;
    }
    case DisplayManager::None:
        return;
    }
    autologinLoaded = autologin;
    radioAutologinYes->setChecked(autologin);
    radioAutologinNo->setChecked(!autologin);
}

void MainWindow::comboDeleteUser_activated(const QString & /*unused*/)
{
    addUserBox->setEnabled(false);
    changePasswordBox->setEnabled(false);
    renameUserBox->setEnabled(false);
    buttonApply->setEnabled(true);
    if (comboDeleteUser->currentIndex() <= 0) {
        refresh();
    }
}

void MainWindow::userNameEdit_textEdited()
{
    deleteUserBox->setEnabled(false);
    changePasswordBox->setEnabled(false);
    renameUserBox->setEnabled(false);
    buttonApply->setEnabled(true);
    if (userNameEdit->text().isEmpty()) {
        refresh();
    }
}

void MainWindow::groupNameEdit_textEdited()
{
    deleteBox->setEnabled(false);
    renameUserBox->setEnabled(false);
    buttonApply->setEnabled(true);
    if (groupNameEdit->text().isEmpty()) {
        refresh();
    }
}

void MainWindow::userComboMembership_activated(const QString & /*unused*/)
{
    const bool loaded = buildListGroups();
    buttonApply->setEnabled(false);
    if (!loaded && !userComboMembership->currentText().isEmpty()) {
        QMessageBox::warning(this, windowTitle(),
                             tr("The group memberships of %1 could not be read, so they cannot be changed.")
                                 .arg(userComboMembership->currentText()));
    }
}

// Fill listGroups with every group, checking those the selected user belongs
// to. Returns whether that membership is complete; applying an incomplete list
// would strip the user of the groups that could not be read (e.g. sudo).
bool MainWindow::buildListGroups()
{
    const QSignalBlocker blocker(listGroups); // itemChanged would enable Apply
    membershipLoaded = false;
    groupNamesLoaded = false;
    listGroups->clear();
    // Read /etc/group and add all the groups in the listGroups
    const QString user = userComboMembership->currentText();
    const QByteArray userLocal8Bit = user.toLocal8Bit();
    const passwd *pw = user.isEmpty() ? nullptr : getpwnam(userLocal8Bit.constData());
    const std::optional<gid_t> primary = pw ? std::optional<gid_t>(pw->pw_gid) : std::nullopt;
    QSet<QString> primaryNames;
    QStringList groups;
    QFile groupFile(QStringLiteral("/etc/group"));
    if (groupFile.open(QIODevice::ReadOnly | QIODevice::Text)) {
        const QByteArray contents = groupFile.readAll();
        // A read error leaves a partial list, which is treated like no list.
        if (groupFile.error() == QFileDevice::NoError) {
            for (const QByteArray &line : contents.split('\n')) {
                const QString name = QString::fromUtf8(line).section(':', 0, 0).trimmed();
                if (!name.isEmpty()) {
                    groups << name;
                    bool ok = false;
                    const uint gid = line.split(':').value(2).toUInt(&ok);
                    if (ok && primary && gid == *primary) {
                        primaryNames.insert(name);
                    }
                }
            }
        }
    }
    groupNamesLoaded = !groups.isEmpty();
    if (primary && tabWidget->currentIndex() == Tab::GroupMembership) {
        // NSS can resolve a primary group which has no local /etc/group row.
        if (const group *entry = getgrgid(*primary)) {
            const QString name = QString::fromLocal8Bit(entry->gr_name);
            primaryNames.insert(name);
            if (!groups.contains(name)) {
                groups << name;
            }
        }
    }
    membershipLoaded = groupNamesLoaded && primary && !primaryNames.isEmpty();
    groups.sort();
    for (const QString &group : groups) {
        const bool isPrimary = primaryNames.contains(group);
        const auto member = isPrimary ? std::optional<bool>(true) : isSupplementaryMember(user, group);
        if (!member) {
            membershipLoaded = false;
        }
        const bool checked = member.value_or(false);
        auto *item = new QListWidgetItem;
        item->setText(group);
        item->setCheckState(checked ? Qt::Checked : Qt::Unchecked);
        item->setData(Qt::UserRole, checked);
        if (isPrimary) {
            item->setFlags(item->flags() & ~(Qt::ItemIsUserCheckable | Qt::ItemIsEnabled));
            item->setToolTip(tr("Primary group"));
        }
        listGroups->addItem(item);
    }
    listGroups->setEnabled(membershipLoaded);
    return membershipLoaded;
}

void MainWindow::buildListGroupsToRemove()
{
    listGroupsToRemove->clear();
    QFile file("/etc/group");
    if (!file.open(QIODevice::ReadOnly)) {
        qDebug() << "Can't open /etc/group";
        exit(EXIT_FAILURE);
    }
    QStringList groups = QString(file.readAll()).split('\n');
    groups.sort();
    for (const auto &group : std::as_const(groups)) {
        if (!group.isEmpty()) {
            auto *item = new QListWidgetItem;
            item->setText(group.section(':', 0, 0));
            if (item->text() == QStringLiteral("root")) {
                continue;
            }
            item->setCheckState(Qt::Unchecked);
            listGroupsToRemove->addItem(item);
        }
    }
    disconnect(listGroupsToRemove, &QListWidget::itemChanged, nullptr, nullptr);
    connect(listGroupsToRemove, &QListWidget::itemChanged, this, [this](QListWidgetItem *item) {
        buttonApply->setEnabled(true);
        addBox->setDisabled(true);
        if (item->checkState() == Qt::Checked) {
            return;
        }
        for (int i = 0; i < listGroupsToRemove->count(); ++i) {
            auto *listItem = listGroupsToRemove->item(i);
            if (listItem && listItem->checkState() == Qt::Checked) {
                return;
            }
        }
        refresh();
    });
}

bool MainWindow::commandExists(const QString &command) const
{
    if (!QStandardPaths::findExecutable(command).isEmpty()) {
        return true;
    }
    // Fallback: check sbin paths which may not be in $PATH when launched from desktop menu
    for (const QString &path : {"/usr/sbin/", "/sbin/"}) {
        if (QFileInfo::exists(path + command)) {
            return true;
        }
    }
    return false;
}

bool MainWindow::isExcludedCopyDestination(const QString &path) const
{
    const QString destination = QFileInfo(path).canonicalFilePath();
    if (destination.isEmpty()) {
        return false;
    }

    const QStringList excludedUsers {currentLogname(), fromUserComboBox->currentText()};
    for (const QString &user : excludedUsers) {
        if (user.isEmpty()) {
            continue;
        }
        const QString home = canonicalAccountHome(user);
        if (!home.isEmpty() && (destination == home || destination.startsWith(home + '/'))) {
            return true;
        }
    }
    return false;
}

QString MainWindow::adminGroupName() const
{
    const QStringList candidateGroups {"sudo", "wheel"};
    for (const auto &group : candidateGroups) {
        if (getgrnam(group.toLocal8Bit().constData()) != nullptr) {
            return group;
        }
    }

    // Fall back to reading /etc/group directly: on a live/rescue session NSS
    // can be unavailable or misconfigured even though the file itself is fine.
    QFile groupFile("/etc/group");
    if (!groupFile.open(QIODevice::ReadOnly | QIODevice::Text)) {
        return {};
    }

    const QString contents = QString::fromUtf8(groupFile.readAll());
    for (const auto &group : candidateGroups) {
        QRegularExpression rx(QStringLiteral("^%1:").arg(QRegularExpression::escape(group)), QRegularExpression::MultilineOption);
        if (rx.match(contents).hasMatch()) {
            return group;
        }
    }

    return {};
}

QString MainWindow::defaultShellPath() const
{
    auto normalizedShell = [](QString shellPath) {
        shellPath = shellPath.trimmed();
        if (shellPath.endsWith("/sh") || !QFileInfo(shellPath).isExecutable()) {
            for (const QString &bash : {QStringLiteral("/bin/bash"), QStringLiteral("/usr/bin/bash")}) {
                const QString listed = listedLoginShell(bash);
                if (!listed.isEmpty()) {
                    return listed;
                }
            }
        }
        return shellPath;
    };

#if BUILD_FOR_ARCH
    // For Arch Linux, check /etc/default/useradd first
    QFile userAddDefault("/etc/default/useradd");
    if (userAddDefault.open(QIODevice::ReadOnly | QIODevice::Text)) {
        while (!userAddDefault.atEnd()) {
            const QString line = QString::fromUtf8(userAddDefault.readLine()).trimmed();
            if (line.startsWith("SHELL=")) {
                return normalizedShell(line.section('=', 1).remove('"'));
            }
        }
    }

    // Fallback to /etc/adduser.conf
    QFile adduserConf("/etc/adduser.conf");
    if (adduserConf.open(QIODevice::ReadOnly | QIODevice::Text)) {
        while (!adduserConf.atEnd()) {
            const QString line = QString::fromUtf8(adduserConf.readLine()).trimmed();
            if (line.startsWith("DSHELL=")) {
                return normalizedShell(line.section('=', 1).remove('"'));
            }
        }
    }
#else
    // For Debian-based systems, check /etc/adduser.conf first
    QFile adduserConf("/etc/adduser.conf");
    if (adduserConf.open(QIODevice::ReadOnly | QIODevice::Text)) {
        while (!adduserConf.atEnd()) {
            const QString line = QString::fromUtf8(adduserConf.readLine()).trimmed();
            if (line.startsWith("DSHELL=")) {
                return normalizedShell(line.section('=', 1).remove('"'));
            }
        }
    }

    // Fallback to /etc/default/useradd
    QFile userAddDefault("/etc/default/useradd");
    if (userAddDefault.open(QIODevice::ReadOnly | QIODevice::Text)) {
        while (!userAddDefault.atEnd()) {
            const QString line = QString::fromUtf8(userAddDefault.readLine()).trimmed();
            if (line.startsWith("SHELL=")) {
                return normalizedShell(line.section('=', 1).remove('"'));
            }
        }
    }
#endif

    return normalizedShell("/usr/bin/bash");
}

QStringList MainWindow::defaultExtraGroups() const
{
    QFile adduserConf("/etc/adduser.conf");
    if (!adduserConf.open(QIODevice::ReadOnly | QIODevice::Text)) {
        return {};
    }

    while (!adduserConf.atEnd()) {
        const QString line = QString::fromUtf8(adduserConf.readLine()).trimmed();
        if (!line.startsWith("EXTRA_GROUPS=")) {
            continue;
        }
        QString groups = line.section('=', 1).remove('"');
        return groups.split(QRegularExpression("[\\s,]+"), Qt::SkipEmptyParts);
    }

    return {};
}

// apply but do not close
void MainWindow::buttonApply_clicked()
{
    if (!buttonApply->isEnabled()) {
        return;
    }

    // Start each operation with a clean elevation state so a refusal during this
    // Apply can be detected and the affected tab reverted afterwards.
    shell->resetElevationError();

    switch (tabWidget->currentIndex()) {
    case Tab::Options:
        setCursor(QCursor(Qt::WaitCursor));
        applyOptions();
        setCursor(QCursor(Qt::ArrowCursor));
        break;
    case Tab::Copy:
        applyDesktop();
        buttonApply->setEnabled(false);
        break;
    case Tab::AddRemoveGroup:
        setCursor(QCursor(Qt::WaitCursor));
        applyGroup();
        setCursor(QCursor(Qt::ArrowCursor));
        buttonApply->setEnabled(false);
        break;
    case Tab::GroupMembership:
        setCursor(QCursor(Qt::WaitCursor));
        applyMembership();
        setCursor(QCursor(Qt::ArrowCursor));
        break;
    default:
        setCursor(QCursor(Qt::WaitCursor));
        if (addUserBox->isEnabled()) {
            applyAdd();
        } else if (deleteUserBox->isEnabled()) {
            applyDelete();
            buttonApply->setEnabled(false);
        } else if (changePasswordBox->isEnabled()) {
            applyChangePass();
        } else if (renameUserBox->isEnabled()) {
            applyRename();
        }
        setCursor(QCursor(Qt::ArrowCursor));
        break;
    }

    // Elevation was refused mid-operation: the privileged helper made no change,
    // so reload the current tab to discard any pending selections and reflect the
    // unchanged system state.
    if (shell->elevationError()) {
        refresh();
    }
}

void MainWindow::tabWidget_currentChanged()
{
    refresh();
}

// Close but do not apply
void MainWindow::buttonCancel_clicked()
{
    closeApp();
}

void MainWindow::buttonAbout_clicked()
{
    hide();
    displayAboutMsgBox(
        tr("About %1").arg(windowTitle()),
        "<p align=\"center\"><b><h2>" + windowTitle() + "</h2></b></p><p align=\"center\">" + tr("Version: ") + VERSION
            + "</p><p align=\"center\"><h3>" + tr("Simple user configuration for MX Linux")
            + R"(</h3></p><p align="center"><a href="http://mxlinux.org">http://mxlinux.org</a><br /></p><p align="center">)"
            + tr("Copyright (c) MX Linux") + "<br /><br /></p>",
        "/usr/share/doc/mx-user/license.html", tr("%1 License").arg(windowTitle()));
    show();
}

void MainWindow::buttonHelp_clicked()
{
    const QString lang = QLocale().bcp47Name();
    QString helpPath = "/usr/share/doc/mx-user/mx-user.html";

    if (lang.startsWith("fr")) {
        helpPath = "/usr/share/doc/mx-user/mx-user_fr.html";
    }

    displayHelpDoc(helpPath, tr("%1 Help").arg(windowTitle()));
}

void MainWindow::comboChangePass_activated(const QString & /*unused*/)
{
    addUserBox->setEnabled(false);
    deleteUserBox->setEnabled(false);
    renameUserBox->setEnabled(false);
    buttonApply->setEnabled(true);
    if (comboChangePass->currentIndex() <= 0) {
        refresh();
    }
}

void MainWindow::toUserComboBox_activated(const QString &)
{
    if (toUserComboBox->currentIndex() >= 0 && toUserComboBox->currentIndex() == toUserComboBox->count() - 1) {
        QString dir = QFileDialog::getExistingDirectory(this, tr("Select folder to copy to"), "/",
                                                        QFileDialog::ShowDirsOnly | QFileDialog::DontResolveSymlinks);
        if (!dir.isEmpty()) {
            if (isExcludedCopyDestination(dir)) {
                QMessageBox::information(
                    this, windowTitle(),
                    tr("You cannot copy to the source desktop or the desktop you are logged in to."));
                toUserComboBox->setCurrentIndex(toUserComboBox->currentIndex() - 1);
                buttonApply->setEnabled(!toUserComboBox->currentText().isEmpty());
                syncProgressBar->setValue(0);
                return;
            }
            toUserComboBox->removeItem(toUserComboBox->currentIndex());
            if (toUserComboBox->findText(dir, Qt::MatchExactly | Qt::MatchCaseSensitive) == -1) {
                toUserComboBox->addItem(dir);
            }
            toUserComboBox->setCurrentIndex(toUserComboBox->findText(dir, Qt::MatchExactly | Qt::MatchCaseSensitive));
            toUserComboBox->addItem(tr("browse..."));
        } else {
            toUserComboBox->setCurrentIndex(toUserComboBox->currentIndex() - 1);
        }
    }
    buttonApply->setEnabled(true);
    syncProgressBar->setValue(0);
}

void MainWindow::copyRadioButton_clicked()
{
    buttonApply->setEnabled(true);
    syncProgressBar->setValue(0);
}

void MainWindow::syncRadioButton_clicked()
{
    buttonApply->setEnabled(true);
    syncProgressBar->setValue(0);
}

void MainWindow::entireRadioButton_clicked()
{
    buttonApply->setEnabled(true);
    syncProgressBar->setValue(0);
}

void MainWindow::docsRadioButton_clicked()
{
    buttonApply->setEnabled(true);
    syncProgressBar->setValue(0);
}

void MainWindow::mozillaRadioButton_clicked()
{
    buttonApply->setEnabled(true);
    syncProgressBar->setValue(0);
}

void MainWindow::sharedRadioButton_clicked()
{
    buttonApply->setEnabled(true);
    syncProgressBar->setValue(0);
}

void MainWindow::comboRenameUser_activated(const QString & /*unused*/)
{
    addUserBox->setEnabled(false);
    changePasswordBox->setEnabled(false);
    deleteUserBox->setEnabled(false);
    buttonApply->setEnabled(true);
    if (comboRenameUser->currentIndex() <= 0) {
        refresh();
    }
}

void MainWindow::checkGroups_stateChanged(Qt::CheckState /*unused*/)
{
    updateOptionsApply();
}

void MainWindow::checkMozilla_stateChanged(Qt::CheckState /*unused*/)
{
    updateOptionsApply();
}

void MainWindow::radioAutologinYes_clicked()
{
    updateOptionsApply();
}

void MainWindow::radioAutologinNo_clicked()
{
    updateOptionsApply();
}

void MainWindow::updateOptionsApply()
{
    const bool loginChanged = displayManager != DisplayManager::None && groupBox->isEnabled()
        && radioAutologinYes->isChecked() != autologinLoaded;
    buttonApply->setEnabled(userComboBox->currentIndex() >= 0 && (checkGroups->isChecked() || checkMozilla->isChecked() || loginChanged));
}
