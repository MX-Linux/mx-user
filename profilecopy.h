#pragma once

#include <QString>
#include <optional>
#include <sys/types.h>

struct CopyOwner
{
    uid_t uid;
    gid_t gid;
};

enum class ProfileCopyResult { Complete = 0, Failed = 1, MetadataWarning = 81, SourceChanged = 82 };

ProfileCopyResult copyProfile(const QString &source, const QString &destination, bool sync, std::optional<CopyOwner> owner);
