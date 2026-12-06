/**********************************************************************
 *
 **********************************************************************
 * Copyright (C) 2023-2026 MX Authors
 *
 * Authors: Adrian <adrian@mxlinux.org>
 *          MX Linux <http://mxlinux.org>
 *
 * This is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this package. If not, see <http://www.gnu.org/licenses/>.
 **********************************************************************/
#pragma once

#include <QHash>
#include <QStringList>
#include <optional>

inline constexpr int HelperToolUnavailable = 125;

inline const QString starting_home {qEnvironmentVariable("HOME")};

// No result indicates a read error. A null QString means the key is absent;
// an explicitly empty key overrides lower-priority configuration files.
[[nodiscard]] std::optional<QString> readIniAutologin(const QString &path);

// The account rename succeeded, but at least one post-rename operation failed.
inline constexpr int RenamePartiallyCompleted = 80;

[[nodiscard]] QString listedLoginShell(const QString &requested);
[[nodiscard]] QString currentLogname();
[[nodiscard]] QString canonicalAccountHome(const QString &name);

// LightDM merges keys within each seat section before applying matching seat
// sections in their original order, with Seat:* as the initial default.
struct LightdmAutologin
{
    QStringList sections;
    QHash<QString, QString> users;
    [[nodiscard]] QString autologinSectionForSeat(const QString &seat) const;
    [[nodiscard]] QString userForSeat(const QString &seat) const;
};
[[nodiscard]] std::optional<LightdmAutologin> readLightdmAutologin();
