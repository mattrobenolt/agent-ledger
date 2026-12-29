# Colophon for Neovim

Inline agent blame virtual text on the current line plus `:ColophonOpen` to resume the originating agent session.

## Setup

Copy `colophon.lua` to `~/.config/nvim/lua/colophon.lua` (or add `extensions/neovim` to `runtimepath`), then add to `init.lua`:

```lua
require("colophon").setup()
vim.keymap.set("n", "<leader>co", "<cmd>ColophonOpen<cr>", { desc = "Open Colophon session" })
```

Requires `colo` on `PATH`.
