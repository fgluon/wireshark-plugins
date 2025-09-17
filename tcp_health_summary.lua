-- tcp_health_summary.lua
-- Wireshark Lua plugin: summarize TCP flow health with clear per-direction loss indicators
-- Menu: Tools → TCP Health Summary

if not gui_enabled() then return end

-- === Field extractors ===
local f_sport    = Field.new("tcp.srcport")
local f_dport    = Field.new("tcp.dstport")
local f_len      = Field.new("tcp.len")
local f_syn      = Field.new("tcp.flags.syn")
local f_ack      = Field.new("tcp.flags.ack")
local f_fin      = Field.new("tcp.flags.fin")
local f_rst      = Field.new("tcp.flags.reset")

local f_retx     = Field.new("tcp.analysis.retransmission")
local f_fretex   = Field.new("tcp.analysis.fast_retransmission")
local f_sretex   = Field.new("tcp.analysis.spurious_retransmission")
local f_dupack   = Field.new("tcp.analysis.duplicate_ack")
local f_ooo      = Field.new("tcp.analysis.out_of_order")
local f_lostseg  = Field.new("tcp.analysis.lost_segment")
local f_rto      = Field.new("tcp.analysis.rto")               -- absent on some builds → guarded
local f_zerow    = Field.new("tcp.analysis.zero_window")
local f_zwp      = Field.new("tcp.analysis.zero_window_probe")
local f_ackrtt   = Field.new("tcp.analysis.ack_rtt")

local f_sackperm = Field.new("tcp.options.sack_perm")
local f_wscale   = Field.new("tcp.options.wscale.shift")
local f_wsize    = Field.new("tcp.window_size_value")

-- === Helpers ===
local function safe_field(f) return (f and f()) or nil end
local function fmt_pct(n, d) d = (d == 0) and 1 or d; return string.format("%.2f%%", (n/d)*100.0) end

local function addr_port(pinfo, sport, dport)
  local a = tostring(pinfo.src)
  local b = tostring(pinfo.dst)
  local pa = sport and tostring(sport()) or ""
  local pb = dport and tostring(dport()) or ""
  local left, right = a .. ":" .. pa, b .. ":" .. pb
  if left <= right then return left .. " ↔ " .. right else return right .. " ↔ " .. left end
end

local function get_dir_key(pinfo) return tostring(pinfo.src) .. "→" .. tostring(pinfo.dst) end

-- === Flow tables ===
local flows = {}

local function get_or_init_flow(key)
  local f = flows[key]
  if f then return f end
  f = {
    key = key,
    start_ts = nil, end_ts = nil,
    syn_seen=false, synack_seen=false, ack3_seen=false,
    syn_ts=nil, synack_ts=nil, ack3_ts=nil,
    sack_perm=false, wscale_client=nil, wscale_server=nil,
    dirs = {}, total_bytes=0, total_pkts=0
  }
  flows[key] = f
  return f
end

local function dir_tbl(flow, dir)
  local t = flow.dirs[dir]
  if t then return t end
  t = {
    -- identity of this direction (first packet seen for this dir)
    src_ip=nil, src_port=nil, dst_ip=nil, dst_port=nil,

    -- counters
    bytes=0, pkts=0,
    retx=0, fretx=0, sretex=0,
    dupack=0, ooo=0, lostseg=0, rto=0,
    zerow=0, zwp=0,
    rtt_sum=0, rtt_n=0,
    last_win=nil, win_shrinks=0, max_win=0
  }
  flow.dirs[dir] = t
  return t
end

-- === Tap ===
local tap = Listener.new("tcp")
function tap.reset() flows = {} end

function tap.packet(pinfo, tvb)
  local sport_f, dport_f = safe_field(f_sport), safe_field(f_dport)
  if not sport_f or not dport_f then return end

  local flow = get_or_init_flow(addr_port(pinfo, f_sport, f_dport))
  local dir_key = get_dir_key(pinfo)
  local dir  = dir_tbl(flow, dir_key)

  local now = pinfo.abs_ts
  flow.start_ts = flow.start_ts or now
  flow.end_ts   = now

  -- record direction identity once
  if not dir.src_ip then
    dir.src_ip   = tostring(pinfo.src)
    dir.dst_ip   = tostring(pinfo.dst)
    dir.src_port = tonumber(tostring(sport_f))
    dir.dst_port = tonumber(tostring(dport_f))
  end

  local plen = 0
  local len_f = safe_field(f_len)
  if len_f then plen = tonumber(tostring(len_f)) or 0 end

  dir.bytes = dir.bytes + plen
  dir.pkts  = dir.pkts + 1
  flow.total_bytes = flow.total_bytes + plen
  flow.total_pkts  = flow.total_pkts + 1

  -- Handshake tracking
  local syn_f = safe_field(f_syn)
  local ack_f = safe_field(f_ack)
  local syn = (syn_f and tostring(syn_f) ~= "0") or false
  local ack = (ack_f and tostring(ack_f) ~= "0") or false

  if syn and not ack then
    flow.syn_seen = true
    flow.syn_ts = flow.syn_ts or now
    if safe_field(f_sackperm) then flow.sack_perm = true end
    local ws = safe_field(f_wscale); if ws then flow.wscale_client = tonumber(tostring(ws)) end
  elseif syn and ack then
    flow.synack_seen = true
    flow.synack_ts = flow.synack_ts or now
    local ws = safe_field(f_wscale); if ws then flow.wscale_server = tonumber(tostring(ws)) end
  elseif (not flow.ack3_seen) and ack and flow.synack_seen then
    flow.ack3_seen = true
    flow.ack3_ts = flow.ack3_ts or now
  end

  -- Analysis counters
  if safe_field(f_retx)    then dir.retx   = dir.retx   + 1 end
  if safe_field(f_fretex)  then dir.fretx  = dir.fretx  + 1 end
  if safe_field(f_sretex)  then dir.sretex = dir.sretex + 1 end
  if safe_field(f_dupack)  then dir.dupack = dir.dupack + 1 end
  if safe_field(f_ooo)     then dir.ooo    = dir.ooo    + 1 end
  if safe_field(f_lostseg) then dir.lostseg= dir.lostseg+ 1 end
  if safe_field(f_rto)     then dir.rto    = dir.rto    + 1 end
  if safe_field(f_zerow)   then dir.zerow  = dir.zerow  + 1 end
  if safe_field(f_zwp)     then dir.zwp    = dir.zwp    + 1 end

  local ackrtt = safe_field(f_ackrtt)
  if ackrtt then
    local r = tonumber(tostring(ackrtt))
    if r and r > 0 then dir.rtt_sum = dir.rtt_sum + r; dir.rtt_n = dir.rtt_n + 1 end
  end

  -- Window metrics
  local wfi = safe_field(f_wsize)
  if wfi then
    local w = tonumber(tostring(wfi))
    if w then
      if (not dir.max_win) or w > dir.max_win then dir.max_win = w end
      if dir.last_win and w < dir.last_win then dir.win_shrinks = dir.win_shrinks + 1 end
      dir.last_win = w
    end
  end
end

-- === Scoring / formatting ===
local function score_flow(flow)
  local dur  = math.max((flow.end_ts - flow.start_ts), 1e-6)
  local pkts = math.max(flow.total_pkts, 1)
  local bad = 0
  for _,d in pairs(flow.dirs) do
    bad = bad + d.retx + d.fretx + d.sretex + d.ooo + d.lostseg + d.rto + d.dupack + d.zerow + d.zwp
  end
  local score = 100 - math.min(90, (bad / pkts) * 400)
  if score < 0 then score = 0 elseif score > 100 then score = 100 end
  return score, dur
end

local function handshake_info(flow)
  if flow.syn_seen and flow.synack_seen and flow.ack3_seen and flow.syn_ts and flow.ack3_ts then
    local hs = flow.ack3_ts - flow.syn_ts
    return string.format("Handshake: %.3f s  (SACK=%s, WSCALE cli=%s srv=%s)",
      hs, flow.sack_perm and "yes" or "no",
      flow.wscale_client and tostring(flow.wscale_client) or "n/a",
      flow.wscale_server and tostring(flow.wscale_server) or "n/a")
  elseif flow.syn_seen then
    return "Handshake incomplete."
  else
    return "Handshake not observed."
  end
end

-- Compute three headline ratios for a dir table
local function dir_ratios(d)
  local pk = math.max(d.pkts, 1)
  local retrans = fmt_pct(d.retx + d.fretx + d.sretex, pk)
  local dupack  = fmt_pct(d.dupack, pk)
  local ooo     = fmt_pct(d.ooo, pk)
  return retrans, dupack, ooo
end

-- Compute overall ratios for a flow
local function overall_ratios(flow)
  local pk = math.max(flow.total_pkts, 1)
  local total_retx, total_dup, total_ooo = 0,0,0
  for _,d in pairs(flow.dirs) do
    total_retx = total_retx + d.retx + d.fretx + d.sretex
    total_dup  = total_dup  + d.dupack
    total_ooo  = total_ooo  + d.ooo
  end
  return fmt_pct(total_retx, pk), fmt_pct(total_dup, pk), fmt_pct(total_ooo, pk)
end

-- === UI ===
local function open_window()
  local tw = TextWindow.new("TCP Health Summary")

  local arr = {}
  for _,f in pairs(flows) do
    local score, dur = score_flow(f)
    table.insert(arr, {f=f, score=score, dur=dur})
  end
  table.sort(arr, function(a,b) return a.score < b.score end)

  local out = {}
  table.insert(out, string.format("Flows analyzed: %d\n", #arr))
  for i,e in ipairs(arr) do
    local f = e.f
    local o_retx, o_dup, o_ooo = overall_ratios(f)

    table.insert(out, string.rep("─", 80))
    -- Header line with Overall Stats
    table.insert(out, string.format("#%d  %s  Overall Stats: retrans=%s  dupACK=%s  outOfOrder=%s",
      i, f.key, o_retx, o_dup, o_ooo))

    -- Line with score / duration / size and handshake at end
    table.insert(out, string.format("Score: %.1f/100   Duration: %.3f s   Packets: %d   Bytes: %d  %s",
      e.score, e.dur, f.total_pkts, f.total_bytes, handshake_info(f)))

    -- Per-direction concise ratios
    for dkey, d in pairs(f.dirs) do
      local r, du, oo = dir_ratios(d)
      table.insert(out, string.format("  [%s] Direction specific stats: retrans=%s  dupACK=%s  outOfOrder=%s",
        dkey, r, du, oo))
    end
  end

  tw:set(table.concat(out, "\n"))
  tw:append("\nTips: focus on the direction with higher retrans/dupACK/outOfOrder to localize loss vs. reordering.\n")

  tw:add_button("Export CSV", function()
    local base = (Dir and Dir.personal_config_path and Dir.personal_config_path()) or "."
    local filename = base .. "/tcp_health_summary.csv"
    local fh = io.open(filename, "w")
    if not fh then tw:append("\nFailed to write CSV.") return end
    -- Added per-direction columns: src_ip,src_port,dst_ip,dst_port
    fh:write("flow,score,duration_s,packets,bytes,dir,src_ip,src_port,dst_ip,dst_port,pkts,bytes,retrans_pct,dupack_pct,outoforder_pct,retx,fast_retx,spur_retx,dup_ack,ooo,lost_seg,rto,zero_win,zw_probe,avg_ack_rtt\n")
    for _,e in ipairs(arr) do
      local f = e.f
      for dkey,d in pairs(f.dirs) do
        local r, du, oo = dir_ratios(d)
        local avg = (d.rtt_n>0) and (d.rtt_sum/d.rtt_n) or 0
        fh:write(string.format('"%s",%.1f,%.6f,%d,%d,"%s","%s",%s,"%s",%s,%d,%d,"%s","%s","%s",%d,%d,%d,%d,%d,%d,%d,%d,%.6f\n',
          f.key, e.score, e.dur, f.total_pkts, f.total_bytes, dkey,
          d.src_ip or "", d.src_port or 0, d.dst_ip or "", d.dst_port or 0,
          d.pkts, d.bytes, r, du, oo,
          d.retx, d.fretx, d.sretex, d.dupack, d.ooo, d.lostseg, d.rto, d.zerow, d.zwp, avg))
      end
    end
    fh:close()
    tw:append("\nCSV written to: " .. filename)
  end)
end

register_menu("TCP Health Summary", function() retap_packets(); open_window() end, MENU_TOOLS_UNSORTED)