#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QScopeGuard>
#include <QTemporaryDir>
#include <QTest>

#include <unistd.h>

#include "../profilecopy.h"

class TestProfileCopy : public QObject
{
    Q_OBJECT

    static void writeFile(const QString &path, const QByteArray &contents)
    {
        QFile file(path);
        QVERIFY(file.open(QIODevice::WriteOnly));
        QCOMPARE(file.write(contents), contents.size());
    }

    static void checkFile(const QString &path, const QByteArray &contents)
    {
        QFile file(path);
        QVERIFY(file.open(QIODevice::ReadOnly));
        QCOMPARE(file.readAll(), contents);
    }

private slots:
    void copyPreservesExtrasAndSyncPrunesThem()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const QDir source(dir.filePath("source"));
        const QDir dest(dir.filePath("destination"));
        QVERIFY(source.mkpath(".config"));
        QVERIFY(dest.mkpath(".config/old"));
        writeFile(source.filePath(".config/settings"), "new settings");
        writeFile(dest.filePath(".config/settings"), "old");
        writeFile(dest.filePath(".config/old/local"), "keep on copy");
        writeFile(dir.filePath("unrelated"), "outside the profile");
        QVERIFY(QFile::link(dir.filePath("unrelated"), dest.filePath(".config/old/link")));

        QCOMPARE(copyProfile(source.path(), dest.path(), false, std::nullopt), ProfileCopyResult::Complete);
        checkFile(dest.filePath(".config/settings"), "new settings");
        checkFile(dest.filePath(".config/old/local"), "keep on copy");

        QCOMPARE(copyProfile(source.path(), dest.path(), true, std::nullopt), ProfileCopyResult::Complete);
        QVERIFY(!dest.exists(".config/old"));
        checkFile(dest.filePath(".config/settings"), "new settings");
        checkFile(dir.filePath("unrelated"), "outside the profile");
    }

    void syncPrunesDistinctHardLinkWithDifferentCase()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const QDir source(dir.filePath("source"));
        const QDir dest(dir.filePath("destination"));
        QVERIFY(source.mkpath("."));
        QVERIFY(dest.mkpath("."));
        writeFile(source.filePath("Notes"), "keep");
        QCOMPARE(copyProfile(source.path(), dest.path(), false, std::nullopt), ProfileCopyResult::Complete);
        if (dest.exists("notes") || ::link(QFile::encodeName(dest.filePath("Notes")).constData(),
                                          QFile::encodeName(dest.filePath("notes")).constData()) != 0) {
            QSKIP("Requires distinct names and hard links");
        }

        QCOMPARE(copyProfile(source.path(), dest.path(), true, std::nullopt), ProfileCopyResult::Complete);
        checkFile(dest.filePath("Notes"), "keep");
        QVERIFY(!dest.exists("notes"));
    }

    void incompleteScanPreservesConflictingFile()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const QDir source(dir.filePath("source"));
        const QDir dest(dir.filePath("destination"));
        QVERIFY(source.mkpath("notes/sub/hidden"));
        QVERIFY(dest.mkpath("."));
        writeFile(source.filePath("notes/a"), "readable");
        writeFile(dest.filePath("notes"), "original");
        const QString hidden = source.filePath("notes/sub/hidden");
        const auto permissions = QFile::permissions(hidden);
        QVERIFY(QFile::setPermissions(hidden, {}));
        const auto restore = qScopeGuard([&] { QFile::setPermissions(hidden, permissions); });
        if (QFileInfo(hidden).isReadable()) {
            QSKIP("Requires an unprivileged user");
        }

        for (bool sync : {false, true}) {
            QCOMPARE(copyProfile(source.path(), dest.path(), sync, std::nullopt), ProfileCopyResult::Failed);
            checkFile(dest.filePath("notes"), "original");
            QCOMPARE(dest.entryList(QDir::AllEntries | QDir::Hidden | QDir::NoDotAndDotDot), QStringList {"notes"});
        }
    }

    void directoryReplacesFileAfterCopy()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const QDir source(dir.filePath("source"));
        const QDir dest(dir.filePath("destination"));
        QVERIFY(source.mkpath("notes"));
        QVERIFY(dest.mkpath("."));
        writeFile(source.filePath("notes/draft"), "updated");
        writeFile(dest.filePath("notes"), "old");

        QCOMPARE(copyProfile(source.path(), dest.path(), false, std::nullopt), ProfileCopyResult::Complete);
        checkFile(dest.filePath("notes/draft"), "updated");
        QCOMPARE(dest.entryList(QDir::AllEntries | QDir::Hidden | QDir::NoDotAndDotDot), QStringList {"notes"});
    }

    void fileReplacingNonemptyDirectoryRequiresSync()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const QDir source(dir.filePath("source"));
        const QDir dest(dir.filePath("destination"));
        QVERIFY(source.mkpath("."));
        QVERIFY(dest.mkpath("notes"));
        writeFile(source.filePath("notes"), "replacement");
        writeFile(dest.filePath("notes/draft"), "unsaved work");

        QCOMPARE(copyProfile(source.path(), dest.path(), false, std::nullopt), ProfileCopyResult::Failed);
        checkFile(dest.filePath("notes/draft"), "unsaved work");

        QCOMPARE(copyProfile(source.path(), dest.path(), true, std::nullopt), ProfileCopyResult::Complete);
        checkFile(dest.filePath("notes"), "replacement");
    }
};

QTEST_APPLESS_MAIN(TestProfileCopy)
#include "test_profilecopy.moc"
