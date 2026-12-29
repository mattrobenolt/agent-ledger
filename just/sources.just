# Source file lists shared by the lint and format modules. `fd` honors Git
# ignore rules, so the lists include files present in the working tree without
# scanning build artifacts. The Codex launcher is a shell script without an
# extension, so add it explicitly.
sh_scripts := `{ fd --type f --hidden --exclude .git '\.sh$'; echo extensions/codex/bin/codex-colo; } | tr '\n' ' '`
just_files := `fd --type f --hidden --exclude .git '(?i)^justfile$|\.just$' | tr '\n' ' '`
