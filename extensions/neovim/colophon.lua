-- Colophon inline blame & session opener for Neovim (zero external plugin deps).
-- Usage in init.lua:
--   require("colophon").setup()

local M = {}

local ns = vim.api.nvim_create_namespace("colophon_blame")
local buf_cache = {}

local function short_session(sid)
  if not sid or sid == "" then
    return ""
  end
  return #sid > 8 and sid:sub(-8) or sid
end

local function format_virtual_text(entry)
  if not entry or type(entry) ~= "table" then
    return nil
  end
  local loc = entry.local or {}
  local unsealed = type(loc.unsealed) == "table" and loc.unsealed or {}
  local ext = type(entry.ext) == "table" and entry.ext or {}
  local agent = unsealed.agent or ext.agent
  local model = unsealed.model or ext.model
  local sid = entry.session
  local parts = {}
  if agent then
    table.insert(parts, tostring(agent))
  end
  if model then
    local short_model = tostring(model):match("([^/]+)$") or tostring(model)
    table.insert(parts, short_model)
  end
  if sid and sid ~= "" then
    table.insert(parts, "[" .. short_session(tostring(sid)) .. "]")
  end
  if #parts == 0 then
    return "  ✓ agent-authored"
  end
  return "  ✓ " .. table.concat(parts, " · ")
end

local function render_line(bufnr)
  if not vim.api.nvim_buf_is_valid(bufnr) then
    return
  end
  vim.api.nvim_buf_clear_namespace(bufnr, ns, 0, -1)
  local map = buf_cache[bufnr]
  if not map then
    return
  end
  local lnum = vim.api.nvim_win_get_cursor(0)[1]
  local row = map[lnum]
  if not row or not row.agent then
    return
  end
  local text = format_virtual_text(row.agent)
  if text then
    vim.api.nvim_buf_set_extmark(bufnr, ns, lnum - 1, 0, {
      virt_text = { { text, "Comment" } },
      virt_text_pos = "eol",
    })
  end
end

function M.refresh(bufnr)
  bufnr = bufnr or vim.api.nvim_get_current_buf()
  local file = vim.api.nvim_buf_get_name(bufnr)
  if file == "" or vim.fn.filereadable(file) == 0 then
    return
  end
  vim.system({ "colo", "git", "blame", file, "--json" }, { text = true }, function(res)
    if res.code ~= 0 or not res.stdout or res.stdout == "" then
      return
    end
    local ok, rows = pcall(vim.json.decode, res.stdout)
    if not ok or type(rows) ~= "table" then
      return
    end
    local by_line = {}
    for _, item in ipairs(rows) do
      if type(item) == "table" and item.line then
        by_line[item.line] = item
      end
    end
    vim.schedule(function()
      buf_cache[bufnr] = by_line
      if vim.api.nvim_get_current_buf() == bufnr then
        render_line(bufnr)
      end
    end)
  end)
end

function M.open_current_line()
  local bufnr = vim.api.nvim_get_current_buf()
  local map = buf_cache[bufnr]
  local lnum = vim.api.nvim_win_get_cursor(0)[1]
  local row = map and map[lnum]
  if not row or not row.sha then
    vim.notify("Colophon: no commit provenance for current line", vim.log.levels.INFO)
    return
  end
  vim.cmd("tabnew | terminal colo open " .. vim.fn.shellescape(row.sha))
end

function M.setup()
  local group = vim.api.nvim_create_augroup("ColophonBlame", { clear = true })
  vim.api.nvim_create_autocmd({ "BufReadPost", "BufWritePost" }, {
    group = group,
    callback = function(ev)
      M.refresh(ev.buf)
    end,
  })
  vim.api.nvim_create_autocmd({ "CursorMoved", "BufEnter" }, {
    group = group,
    callback = function(ev)
      render_line(ev.buf)
    end,
  })
  vim.api.nvim_create_user_command("ColophonRefresh", function()
    M.refresh()
  end, {})
  vim.api.nvim_create_user_command("ColophonOpen", function()
    M.open_current_line()
  end, {})
end

return M
