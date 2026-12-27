/* SPDX-License-Identifier: Apache-2.0 */
#ifndef STANCH_TOOLS_H
#define STANCH_TOOLS_H

#include "stanch/util.h"

/* Stanch starts Git itself, outside the sandbox. A folder that a command can write
 * to may be on the user's PATH, such as a virtual environment in the project, and
 * the command could have left its own "git" there. Only system folders count. */

/* The file of the running Stanch, or NULL. Never looked up by name. */
char *st_self_path(void);

/* Adds a folder that commands can write to, and every repository it is part of. */
void st_tools_add_workspace(st_strv *workspaces, const char *dir);

/* True for the top folder of a Git repository. */
bool st_tools_is_repository(const char *dir);

/* Looks for a program in the trustworthy folders of `path`. `dirs` receives those
 * folders in PATH's format, for the programs that this one starts in turn. */
bool st_tools_find(const char *name, const char *path, const st_strv *workspaces, char **file,
                   char **dirs);

#endif
