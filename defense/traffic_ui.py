#!/usr/bin/env python3
"""Browser view of the lm9edem defense console: overview of the box, and traffic review (search
connections, read both directions, compare two, attack type, ready block command). Stdlib only, offline.

  traffic_ui.py                    # serves $PCAP_DIR (./pcaps), prints the private URL
  traffic_ui.py --dir pcaps --port 8765 --idle 30

Safe by construction:
  - listens on 127.0.0.1 only, never on the game network. From your laptop:
        ssh -L 8765:127.0.0.1:8765 root@<vulnbox>     then open the printed URL
  - every URL needs the random token printed at start (a new one each run)
  - read-only by default: it shows commands and writes nothing but your flow tags (tags.json)
  - with --actions the pages get buttons that run a FIXED list of the kit's own defense scripts (no free-form
    commands); risky ones ask to confirm, each run is recorded in logs/web-actions.log
  - captured bytes are attacker-controlled, so every byte is HTML-escaped before display
  - the port is closed on Ctrl-C, on SIGTERM, and by itself after --idle minutes without a request
"""
import argparse, difflib, glob, hashlib, html, http.server, importlib, json, os, re, secrets, shutil, signal, socket, subprocess, sys, threading, time, urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pcap_search as ps

ap = argparse.ArgumentParser()
ap.add_argument("--dir", default=os.environ.get("PCAP_DIR", "pcaps"))
ap.add_argument("--port", type=int, default=8765)
ap.add_argument("--idle", type=float, default=30, help="minutes without a request before shutting down")
ap.add_argument("--flag-regex", default=os.environ.get("FLAG_REGEX", ""))
ap.add_argument("--last", type=int, default=30, help="only read the newest N capture files (keeps reloads fast)")
ap.add_argument("--eve", default=os.environ.get("SURICATA_EVE", "/var/log/suricata/eve.json"), help="Suricata eve.json, if you run Suricata")
ap.add_argument("--hosts", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "hosts.txt"), help='"<ip> <name>" per line, for the map')
ap.add_argument("--actions", action="store_true",
                help="let the pages run the kit's own defense scripts (a fixed list; the risky ones ask to confirm). Off = read-only")
ap.add_argument("--bucket", type=float, default=float(os.environ.get("TICK_SECONDS", 120)), help="seconds per bar in the timeline")
args = ap.parse_args()
flag_re = re.compile(args.flag_regex.encode()) if args.flag_regex and "{{" not in args.flag_regex else None
TOKEN = secrets.token_urlsafe(18)
last_hit = time.time()
cache = {"flows": [], "by_id": {}, "nfiles": 0}
TAGS_FILE = os.path.join(args.dir, "tags.json")
lock = threading.Lock()
CSS = """
:root{--bg:#08090b;--chalk:#08090b;--panel:#0e1114;--panel2:#13171b;--ink:#d6dde4;--soft:#8b96a1;--line:#252b32;--hair:#181c21;
--teal:#5fd0c8;--teal-d:#8ae6df;--teal-wash:rgba(95,208,200,.08);--violet:#b07cff;--violet-d:#c9a3ff;--mint:#5fd0c8;--rail:#0b0d10;--rail-2:#161a1f;
--red:#ff5d5d;--red-d:#ff8a8a;--red-wash:rgba(255,93,93,.10);--saffron:#f5b83d;--saffron-wash:rgba(245,184,61,.11);--leaf:#4ade80;--leaf-wash:rgba(74,222,128,.10);
--r:3px;--rc:2px;--mono:"JetBrains Mono","Cascadia Mono","DejaVu Sans Mono",ui-monospace,Menlo,Consolas,monospace;--sans:var(--mono)}
*{box-sizing:border-box}html{font-size:14px;-webkit-text-size-adjust:100%;color-scheme:dark}
body{margin:0;color:var(--ink);font:1rem/1.6 var(--mono);background:var(--bg);
background-image:radial-gradient(rgba(176,124,255,.16) 1px,transparent 1.3px);background-size:16px 16px;min-height:100vh}
body::after{content:"";position:fixed;inset:0;pointer-events:none;background:repeating-linear-gradient(0deg,rgba(255,255,255,.018) 0 1px,transparent 1px 3px);z-index:50}
a{color:var(--teal);text-decoration:none;border-bottom:1px dotted rgba(95,208,200,.45)}a:hover{color:var(--teal-d);border-bottom-style:solid}
:focus-visible{outline:2px solid var(--violet);outline-offset:2px}
::selection{background:var(--violet);color:#0b0710}
.skip{position:absolute;left:-999px}.skip:focus{left:1rem;top:1rem;background:var(--panel);padding:.5rem 1rem;z-index:99}
/* top bar */
header.nav{position:sticky;top:0;z-index:40;display:flex;align-items:center;gap:1.5rem;padding:.6rem 1.5rem;background:rgba(8,9,11,.92);border-bottom:1px solid var(--line);backdrop-filter:blur(4px)}
.logo{border:0;display:flex;align-items:center;gap:.6rem;flex:none}.logo:hover{border:0}.logo small{color:var(--soft);font-size:.8rem;line-height:1.2}
.links{display:flex;gap:.1rem;flex:1;justify-content:safe center;flex-wrap:nowrap;overflow-x:auto;scrollbar-width:none}
.links a{border:0;color:#c3ccd5;padding:.35rem .55rem;border-radius:var(--rc);display:inline-flex;gap:.4rem;align-items:center;white-space:nowrap}
.links a:hover{background:var(--panel2);color:#fff}.links a[aria-current]{color:var(--teal);background:var(--teal-wash)}.links a[aria-current]::before{content:">";color:var(--violet)}
.badge{color:var(--red);font-weight:700;font-size:.85rem}.badge::before{content:"["}.badge::after{content:"]"}
.chips{display:flex;gap:.4rem;flex-wrap:wrap;justify-content:flex-end;font-size:.8rem}
.chip{border:1px solid var(--line);color:var(--soft);padding:.05rem .5rem;border-radius:var(--rc);white-space:nowrap}
.chip.on{border-color:var(--red);color:var(--red)}.chip.live::before{content:"●";color:var(--leaf);margin-right:.35rem;animation:pulse 2s ease-in-out infinite}
@keyframes pulse{50%{opacity:.35}}@keyframes blink{50%{opacity:0}}
/* framed column, as on the reference: solid surface inside thin vertical rules, the dot grid outside */
.frame{max-width:92rem;margin:0 auto;min-height:calc(100vh - 3.2rem);background:var(--bg);border-left:1px solid var(--line);border-right:1px solid var(--line);
padding:1rem 2rem 2rem;display:flex;flex-direction:column}
.prompt{color:var(--soft);font-size:.9rem;margin:.2rem 0 .9rem}.prompt b{color:var(--leaf);font-weight:500}.prompt i{font-style:normal;color:var(--violet)}
.prompt .cur{display:inline-block;width:.6em;height:1.05em;background:var(--teal);vertical-align:-.15em;margin-left:.2rem;animation:blink 1.1s steps(1) infinite}
.head{display:flex;justify-content:space-between;align-items:flex-start;gap:1rem;flex-wrap:wrap;margin-bottom:.9rem}
h1{position:relative;isolation:isolate;font-size:2.2rem;line-height:1.1;margin:0;font-weight:800;letter-spacing:-.02em;color:#ece3ff}
h1::before{content:attr(data-t);position:absolute;inset:0;transform:translate(.07em,.07em);color:transparent;-webkit-text-stroke:1px var(--mint);z-index:-1;pointer-events:none}
h2{font-size:1.05rem;margin:1.75rem 0 .6rem;font-weight:700;color:#fff}h2::before{content:"## ";color:var(--violet)}
h3{font-size:1.05rem;margin:0 0 .5rem;color:#fff}h4{margin:1.25rem 0 .4rem;font-size:1rem;color:#fff}p{margin:.4rem 0;max-width:80ch}
b,strong{color:#fff}
.pagefoot{margin-top:auto;padding-top:2.5rem;display:flex;justify-content:space-between;gap:1rem;flex-wrap:wrap;font-size:.8rem;color:var(--soft)}
.sig{display:inline-flex;align-items:center;gap:.45rem;color:var(--teal);letter-spacing:.08em}.sig::before{content:"//";color:var(--violet)}
h1,.state,.alert,.next{overflow-wrap:anywhere}
/* tabs */
.tabs{display:flex;gap:.1rem;flex-wrap:wrap;border-bottom:1px solid var(--line);margin:0 0 1.25rem}
.tabs a{border:0;padding:.45rem .85rem;color:var(--soft);border-bottom:2px solid transparent;margin-bottom:-1px}
.tabs a:hover{color:#fff;background:var(--panel2)}.tabs a[aria-current]{color:var(--teal);border-bottom-color:var(--teal)}
/* buttons */
button,.btn{display:inline-flex;align-items:center;justify-content:center;gap:.4rem;min-height:2.3rem;padding:.35rem .95rem;font:600 .92rem/1.2 var(--mono);border-radius:var(--rc);
border:1px solid var(--violet);background:var(--violet);color:#120a1f;cursor:pointer;transition:background .12s,box-shadow .12s}
button:hover,.btn:hover{background:var(--violet-d);color:#120a1f;border-color:var(--violet-d);box-shadow:0 0 0 3px rgba(176,124,255,.18)}
button:active,.btn:active{transform:translateY(1px)}
button.quiet{background:transparent;color:var(--teal);border-color:var(--teal)}button.quiet:hover{background:var(--teal-wash);color:var(--teal-d);box-shadow:none}
button.risky{background:transparent;color:var(--red);border-color:var(--red)}button.risky:hover{background:var(--red);color:#1a0505;box-shadow:0 0 0 3px rgba(255,93,93,.18)}
button[name=clear]{background:none;border-color:transparent;color:var(--soft);font-weight:500}button[name=clear]:hover{background:var(--panel2);color:#fff;box-shadow:none}
.btn.ghost{background:transparent;color:var(--teal);border-color:var(--line)}.btn.ghost:hover{border-color:var(--teal);background:var(--teal-wash)}
.bar{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center}.bar form{margin:0}
/* inputs */
input,select{font:inherit;color:var(--ink);background:var(--bg);border:1px solid var(--line);min-height:2.3rem;padding:.3rem .65rem;border-radius:var(--rc)}
input::placeholder{color:#5c6670}input:hover,select:hover{border-color:#3a434c}input:focus,select:focus{border-color:var(--teal)}
input[type=checkbox]{min-height:0;width:1rem;height:1rem;accent-color:var(--violet);vertical-align:-.15rem}
form.filters{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center;background:var(--panel);border:1px solid var(--line);border-radius:var(--r);padding:.6rem .75rem;margin:.75rem 0}
form.filters::before{content:"filter:";color:var(--violet);margin-right:.2rem}
/* status line + call-out */
.state{font-size:1.4rem;font-weight:700;line-height:1.25;margin:0}.state::before{content:"$ ";color:var(--soft);font-weight:400}
.state.bad{color:var(--red);text-shadow:0 0 18px rgba(255,93,93,.35)}.state.good{color:var(--leaf);text-shadow:0 0 18px rgba(74,222,128,.25)}
.next{background:var(--panel);border:1px solid var(--line);border-left:3px solid var(--teal);border-radius:var(--r);padding:.9rem 1.2rem;margin:1rem 0;max-width:66rem}
.next.urgent{border-left-color:var(--red);background:linear-gradient(90deg,var(--red-wash),var(--panel) 40%)}.next>b{display:block;font-size:1.02rem;margin-bottom:.25rem}
.next>b::before{content:"> ";color:var(--violet)}.next ol{margin:.4rem 0 0;padding-left:1.4rem}
.cmd,.alert .do{font-family:var(--mono);font-size:.9rem;color:var(--leaf);background:var(--bg);border:1px solid var(--hair);border-radius:var(--rc);padding:.35rem .6rem;margin-top:.45rem;user-select:all;overflow-wrap:anywhere}
.cmd::before{content:"$ ";color:var(--soft)}
/* stat tiles */
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(11.5rem,100%),1fr));gap:.75rem;margin:1.1rem 0 1.4rem}
.stat{display:block;background:var(--panel);border:1px solid var(--line);border-radius:var(--r);padding:.7rem .9rem .75rem;color:var(--ink);border-top:2px solid var(--line)}
.stat:hover{border-color:var(--teal);color:var(--ink)}.stat .k{font-size:.82rem;color:var(--soft)}.stat .v{font-size:2rem;font-weight:800;line-height:1.15;font-variant-numeric:tabular-nums;color:#fff}
.stat .h{font-size:.8rem;color:var(--soft)}.stat.ok{border-top-color:var(--leaf)}.stat.ok .v{color:var(--leaf)}.stat.warn{border-top-color:var(--saffron)}.stat.warn .v{color:var(--saffron)}
.stat.bad{border-top-color:var(--red)}.stat.bad .v{color:var(--red);text-shadow:0 0 16px rgba(255,93,93,.35)}
/* expandable panels: [+] closed, [-] open */
.dash{display:grid;grid-template-columns:minmax(0,5fr) minmax(0,7fr);gap:1rem;align-items:start}.col{display:grid;gap:1rem}
details.panel{background:var(--panel);border:1px solid var(--line);border-radius:var(--r);overflow:hidden}
details.panel>summary{list-style:none;display:flex;align-items:center;gap:.6rem;padding:.6rem .9rem;cursor:pointer;font-weight:700;color:#fff;user-select:none}
details.panel>summary::-webkit-details-marker{display:none}details.panel>summary::before{content:"[+]";color:var(--violet);font-weight:500}
details.panel[open]>summary::before{content:"[-]"}details.panel>summary:hover{background:var(--panel2)}
details.panel>summary .meta{margin-left:auto;font-weight:400;color:var(--soft);font-size:.85rem}details.panel[open]>summary{border-bottom:1px solid var(--line)}
details.panel>.in{padding:.7rem .9rem .9rem}details.panel>.in>:first-child{margin-top:0}
details:not(.panel){margin:.75rem 0}details:not(.panel)>summary{cursor:pointer;color:var(--teal);padding:.25rem 0}
ul.plain{list-style:none;padding:0;margin:0}ul.plain li{display:flex;justify-content:space-between;align-items:center;gap:1rem;padding:.38rem 0;border-bottom:1px dashed var(--hair)}ul.plain li:last-child{border-bottom:0}
.pill{display:inline-flex;align-items:center;gap:.25rem;padding:0;font-weight:700;font-size:.86rem;white-space:nowrap;background:none!important}
.pill::before{content:"[ "}.pill::after{content:" ]"}.pill.up{color:var(--leaf)}.pill.down{color:var(--red)}.pill.off{color:var(--saffron)}
.meter{height:.5rem;background:var(--hair);border:1px solid var(--line);overflow:hidden;margin-top:.4rem}.meter i{display:block;height:100%;background:repeating-linear-gradient(90deg,var(--teal) 0 6px,transparent 6px 8px)}
.meter i.hot{background:repeating-linear-gradient(90deg,var(--red) 0 6px,transparent 6px 8px)}
/* alerts */
.alert{border:1px solid var(--line);border-left:3px solid var(--saffron);background:var(--panel);border-radius:var(--r);padding:.55rem .9rem;margin:.5rem 0;max-width:76rem}
.alert.crit{border-left-color:var(--red);background:linear-gradient(90deg,var(--red-wash),var(--panel) 35%)}.alert .t{color:var(--soft);font-size:.86rem;margin-right:.5rem}
.act{background:var(--panel);border:1px solid var(--line);border-radius:var(--r);padding:.8rem 1rem;margin:.6rem 0;max-width:66rem}.act>b{color:#fff}.act>b::before{content:"./";color:var(--violet)}
.act form{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center;margin-top:.55rem}.act p{margin:.2rem 0;color:var(--soft)}
/* tables */
.tablewrap{overflow-x:auto;border:1px solid var(--line);border-radius:var(--r);background:var(--panel)}.tablewrap table{border:0}
table{border-collapse:collapse;width:100%;background:var(--panel);border:1px solid var(--line);font-variant-numeric:tabular-nums}
th{text-align:left;font-weight:600;font-size:.82rem;color:var(--violet);background:var(--panel2);position:sticky;top:0}
td,th{padding:.42rem .75rem;border-bottom:1px solid var(--hair);white-space:nowrap}tr:last-child td{border-bottom:0}td{max-width:44rem;overflow:hidden;text-overflow:ellipsis}
tr.hit td{background:var(--red-wash)}tr:hover td{background:var(--teal-wash)}td.req{font-size:.86rem;max-width:26rem;color:#aeb8c2}
td:has(code),td:has(.cmd){max-width:none;white-space:normal;overflow:visible}td code{overflow-wrap:anywhere}
.leak{color:var(--red);font-weight:700}.dim{color:var(--soft)}
.tag{display:inline-block;border:1px solid rgba(245,184,61,.4);color:var(--saffron);padding:0 .45rem;border-radius:var(--rc);margin-right:.3rem;font-size:.84rem}
.ids{border-color:rgba(95,208,200,.4);color:var(--teal)}.mine{border-color:rgba(74,222,128,.4);color:var(--leaf)}
pre{font:.86rem/1.5 var(--mono);color:#c8d1da;background:var(--bg);border:1px solid var(--line);border-radius:var(--r);padding:.8rem .9rem;overflow:auto;white-space:pre-wrap;word-break:break-all;margin:.4rem 0}
code{font-family:var(--mono);font-size:.92em;color:var(--leaf);background:var(--bg);border:1px solid var(--hair);padding:.02rem .35rem;border-radius:var(--rc);user-select:all}
.cards{display:flex;flex-wrap:wrap;gap:.75rem;margin:0 0 1rem}.card{display:block;background:var(--panel);border:1px solid var(--line);border-radius:var(--r);padding:.6rem .9rem;color:var(--ink);border-top:2px solid var(--line)}
.card.hit{border-top-color:var(--red)}.card:hover{border-color:var(--teal);color:var(--ink)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(19rem,100%),1fr));gap:1rem;max-width:76rem}.grid section{background:var(--panel);border:1px solid var(--line);border-radius:var(--r);padding:1rem 1.2rem}.grid h2{margin-top:0}
.cols{display:grid;grid-template-columns:1fr 1fr;gap:1rem}.add{color:var(--leaf)}.del{color:var(--red)}.nav a{margin-right:1rem}ol{line-height:1.8;max-width:80ch}
svg.plot{background:var(--panel);border:1px solid var(--line);border-radius:var(--r);display:block}
/* scoreboard strip */
.board{background:var(--rail);border:1px solid var(--line);border-radius:var(--r);padding:1rem 1.2rem 1.1rem;margin:1rem 0 1.1rem;box-shadow:inset 0 1px 0 rgba(176,124,255,.25)}
.board>header{display:flex;justify-content:space-between;align-items:baseline;gap:1rem;flex-wrap:wrap;margin-bottom:.7rem}
.board>header b{color:#fff}.board>header b::before{content:"## ";color:var(--violet)}.board>header span{color:var(--soft);font-size:.82rem}
.lane{display:grid;grid-template-columns:7.5rem minmax(0,1fr) 6.5rem;gap:1rem;align-items:center;padding:.3rem 0}
.lane .name{font-weight:700;color:#fff}.lane .name small{display:block;font-weight:400;color:var(--soft);font-size:.78rem}
.cells{display:grid;grid-template-columns:repeat(var(--n),minmax(0,1fr));gap:3px}.cells i{display:block;height:1.45rem;background:#1a1f25}
.cells i.up{background:#3fae70}.cells i.down{background:#ff5d5d;box-shadow:0 0 8px rgba(255,93,93,.45)}.cells i.mumble{background:#e3a312}.cells i.now{outline:2px solid var(--violet);outline-offset:1px}
.lane .pct{text-align:right;font-variant-numeric:tabular-nums;font-weight:800;font-size:1.15rem;color:#fff}.lane .pct small{display:block;font-weight:400;font-size:.76rem;color:var(--soft)}
.legend{display:flex;gap:1rem;flex-wrap:wrap;margin-top:.6rem;font-size:.8rem;color:var(--soft)}.legend i{display:inline-block;width:.7rem;height:.7rem;margin-right:.35rem;vertical-align:-.05rem}
.axis{display:flex;justify-content:space-between;font-size:.78rem;color:var(--soft);margin:.25rem 0 0;font-variant-numeric:tabular-nums}.board .axis{margin-left:8.5rem;margin-right:7.5rem}
/* connection page */
.toolbar{display:flex;justify-content:space-between;align-items:center;gap:1rem;flex-wrap:wrap;margin-bottom:.9rem}
.case{background:var(--panel);border:1px solid var(--line);border-radius:var(--r);overflow:hidden;margin-bottom:1rem}
.verdict{padding:.6rem 1.2rem;background:var(--panel2);border-bottom:1px solid var(--line);font-weight:700}.verdict.hit{background:var(--red);color:#1a0505;border-color:var(--red)}
.case .who{padding:.85rem 1.2rem .3rem;font-size:1.2rem;font-weight:800;color:#fff;font-variant-numeric:tabular-nums}
dl.facts{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:.5rem 1.5rem;margin:0;padding:.6rem 1.2rem 1.1rem}dl.facts dt{color:var(--violet)}dl.facts dd{margin:0}
dl.facts form{display:flex;flex-wrap:wrap;gap:.4rem;align-items:center;margin-top:.35rem}
.seg{display:inline-flex;border:1px solid var(--line);border-radius:var(--rc);overflow:hidden}.seg a{border:0;padding:.3rem .85rem;color:var(--soft)}
.seg a+a{border-left:1px solid var(--line)}.seg a[aria-current]{background:var(--teal);color:#06110f;font-weight:700}
.pane{background:var(--panel);border:1px solid var(--line);border-radius:var(--r);overflow:hidden;min-width:0}
.pane>header{display:flex;justify-content:space-between;gap:.75rem;padding:.45rem .9rem;background:var(--panel2);border-bottom:1px solid var(--line);font-weight:700;color:#fff}
.pane>header span{font-weight:400;color:var(--soft);font-size:.82rem}.pane pre{border:0;border-radius:0;margin:0;max-height:34rem}
.split{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:1rem;margin-bottom:1rem}
.actgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(20rem,100%),1fr));gap:.75rem;max-width:80rem}
.actgrid .act{margin:0;display:flex;flex-direction:column;max-width:none}.actgrid .act form{margin-top:auto;padding-top:.65rem}
.jobpanel{background:var(--panel);border:1px solid var(--line);border-left:3px solid var(--violet);border-radius:var(--r);margin:0 0 1.2rem;overflow:hidden}
.jobpanel.ok{border-left-color:var(--leaf)}.jobpanel.bad{border-left-color:var(--red)}.jobpanel>header{display:flex;gap:1rem;align-items:baseline;flex-wrap:wrap;padding:.55rem .9rem;background:var(--panel2)}
.jobpanel>header b::before{content:"$ ";color:var(--violet)}.jobpanel>header span{color:var(--soft);font-size:.85rem}.jobpanel.ok>header span{color:var(--leaf)}.jobpanel.bad>header span{color:var(--red)}
.jobpanel.run>header span::after{content:"_";animation:blink 1s steps(1) infinite}.jobpanel .x{margin-left:auto}
.jobpanel pre{border:0;border-radius:0;margin:0;max-height:16rem;background:var(--bg)}.jobpanel>footer{padding:.45rem .9rem;font-size:.88rem}.jobpanel .next{margin:.4rem .9rem .9rem}.jobpanel>p{margin:.4rem .9rem}
.terms{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(30rem,100%),1fr));gap:1rem}
.term{background:var(--bg);border:1px solid var(--line);border-radius:var(--r);overflow:hidden;min-width:0}
.term>header{display:flex;justify-content:space-between;gap:1rem;padding:.4rem .8rem;background:var(--panel2);border-bottom:1px solid var(--line)}.term>header b{color:#fff}
.term>header b::before{content:"● ";color:var(--violet)}.term .scroll{display:flex;flex-direction:column-reverse;height:15rem;overflow:auto}.term.big{grid-column:1/-1}.term.big .scroll{height:max(18rem,calc(100vh - 23rem))}
.term pre{border:0;border-radius:0;margin:0;font-size:.8rem;line-height:1.45;white-space:pre-wrap;overflow:visible}.term .tm{display:flex;gap:.8rem;align-items:center;font-size:.85rem}
.term .c{color:var(--red)}.term .w{color:var(--saffron)}.term .o{color:var(--leaf)}
.calm{display:flex;gap:1.5rem;align-items:center;flex-wrap:wrap}.calm .next{margin:0}
.helpgrid{display:grid;grid-template-columns:minmax(0,80ch) auto;gap:2.5rem;align-items:start}.helpflag{padding-top:.5rem}
svg.flag{display:inline-block;vertical-align:middle;border-radius:1px}
@media(max-width:1100px){.dash{grid-template-columns:1fr}.helpgrid{grid-template-columns:1fr}.helpflag{order:-1}}
@media(max-width:1600px){.chips .chip:not(:last-child){display:none}.logo small{display:none}}
@media(max-width:860px){header.nav{flex-wrap:wrap;gap:.5rem;padding:.5rem .75rem}.links{order:3;flex:1 1 100%;justify-content:flex-start;flex-wrap:nowrap;overflow-x:auto}
.chips{margin-left:auto}.frame{padding:.75rem 1rem 1.5rem;border:0}.cols{grid-template-columns:1fr}h1{font-size:1.7rem}}
@media(max-width:700px){.lane{grid-template-columns:1fr auto}.lane .cells{grid-column:1/-1;grid-row:2}.board .axis{margin:0}.split{grid-template-columns:1fr}.chips .chip:not(.on){display:none}}
@media(prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
"""


def tail_lines(path, max_bytes=2_000_000):
    """Last lines of a text file, reading at most max_bytes from its end."""
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - max_bytes))
            data = f.read()
    except OSError:
        return []
    lines = data.decode(errors="ignore").splitlines()
    return lines[1:] if size > max_bytes else lines  # the first line of a cut is partial


def load_tags():
    try:
        return json.load(open(TAGS_FILE))
    except (OSError, ValueError):
        return {}


def suricata_events():
    """Alert events from the end of eve.json (newest last); [] if there is no file."""
    out = []
    for line in tail_lines(args.eve, 8_000_000):
        if '"alert"' not in line:
            continue
        try:
            e = json.loads(line)
            a = e["alert"]
            out.append(dict(ts=str(e.get("timestamp", ""))[:19].replace("T", " "), sig=str(a["signature"])[:120], sev=int(a.get("severity", 3)),
                            cat=str(a.get("category", ""))[:60], src=e["src_ip"], sp=int(e["src_port"]), dst=e["dest_ip"], dp=int(e["dest_port"])))
        except (ValueError, KeyError, TypeError):
            pass
    return out


def suricata_alerts():
    """{(src, sport, dst, dport): {signature,...}} for attaching alerts to connections."""
    out = {}
    for e in suricata_events():
        out.setdefault((e["src"], e["sp"], e["dst"], e["dp"]), set()).add(e["sig"][:80])
    return out


def flows():
    files = sorted(glob.glob(os.path.join(args.dir, "*.pcap")))[-args.last:]
    eve_sig = os.path.getmtime(args.eve) if os.path.exists(args.eve) else 0
    with lock:
        per, changed = cache.setdefault("per", {}), False
        for path in files:
            sig = (os.path.getmtime(path), os.path.getsize(path))
            if per.get(path, (None,))[0] != sig:
                # shortcut: each file is parsed on its own, so a connection that spans a rotation shows as two flows
                fl = ps.load([path], flag_re)
                for f in fl:
                    # stable id: a link sent to a teammate still points at the same flow after new captures arrive
                    f["id"] = hashlib.sha1(f"{f['ts']}-{f['cip']}-{f['cport']}-{f['sport']}-{len(f['c2s'])}".encode()).hexdigest()[:10]
                    f["nature"] = ps.nature(f["c2s"])
                per[path] = (sig, fl)
                changed = True
        for gone in set(per) - set(files):
            del per[gone]; changed = True
        if changed or eve_sig != cache.get("eve_sig"):
            alerts = suricata_alerts()
            uniq = {}
            for f in (f for _, v in per.values() for f in v):
                uniq.setdefault(f["id"], f)   # two captures running at once write the same connection twice
            fl = sorted(uniq.values(), key=lambda f: f["ts"])
            for f in fl:
                k1, k2 = (f["cip"], f["cport"], f["sip"], f["sport"]), (f["sip"], f["sport"], f["cip"], f["cport"])
                f["ids"] = sorted(alerts.get(k1, set()) | alerts.get(k2, set()))
            cache.update(flows=fl, by_id={f["id"]: f for f in fl}, eve_sig=eve_sig, nfiles=len(files))
        tags = load_tags()
        for f in cache["flows"]:
            f["tags"] = tags.get(f["id"], [])
        return cache["flows"]


def show(b, limit=20000):
    """Escape for HTML; keep text readable, make control bytes visible."""
    t = b[:limit].decode("latin-1")
    t = re.sub(r"[^\x09\x0a\x20-\x7e]", lambda m: "\\x%02x" % ord(m.group()), t.replace("\r\n", "\n"))
    return html.escape(t) + ("\n… truncated" if len(b) > limit else "")


def body_view(b, hexview):
    return html.escape("\n".join(ps.hexdump(b, 80, 16384))) if hexview else show(ps.http_decode(b))


KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_DIR = os.environ.get("LOG_DIR", os.path.join(KIT, "logs"))
SECTIONS = [("", "Overview"), ("live", "Live"), ("alerts", "Alerts"), ("traffic", "Traffic"), ("hardening", "Hardening"), ("scans", "Scans"),
            ("findings", "Bugs"), ("setup", "Setup")] + ([("actions", "Actions")] if args.actions else [])
MODULES = {"alerts": "web_alerts", "hardening": "web_hardening", "scans": "web_scans", "setup": "web_setup", "findings": "web_findings"}


class Ctx:
    token = TOKEN
    kit = KIT
    log_dir = LOG_DIR
    backup_dir = os.environ.get("BACKUP_DIR", os.path.join(KIT, "backups"))
    env_file = os.environ.get("ENV_FILE", os.path.join(KIT, "config.env"))


def module(key):
    try:
        return importlib.import_module(MODULES[key])
    except Exception as e:  # a broken page must not take the whole console down
        print(f"page module {MODULES[key]} unavailable: {e}", flush=True)
        return None


def badges():
    out = {"traffic": sum(f["leaked"] for f in cache["flows"])}
    for key in ("alerts", "scans", "findings"):
        m = module(key)
        try:
            out[key] = m.count(Ctx) if m and hasattr(m, "count") else 0
        except Exception:
            out[key] = 0
    return out


BADGE_HELP = {"traffic": "connections where a flag was sent out", "alerts": "critical alerts among the latest",
              "scans": "critical known vulnerabilities", "findings": "open bugs waiting for a patch"}


def module_page(key, q):
    m = module(key)
    name = dict(SECTIONS)[key]
    if m is None:
        return page(name, f"<h1>{name}</h1><p>This page could not be loaded. The terminal console still works: <code>./lm9edem</code></p>", section=key)
    # re-render only when a file the pages read has changed (auto-refresh would otherwise re-parse big reports every time)
    watch = [os.path.join(LOG_DIR, n) for n in ("alerts.log", "hardening-report.txt", "cve-report.txt", "code_scan.txt", "findings.json")] + \
            [Ctx.env_file, Ctx.backup_dir, os.path.join(KIT, "defense", "rules.txt"), os.path.join(KIT, "defense", "block_patterns.txt")]
    sig = tuple((os.path.getmtime(w), os.path.getsize(w)) if os.path.exists(w) else None for w in watch)
    ck = (key, urllib.parse.urlencode(sorted((k, v[0]) for k, v in q.items())))
    hit = page_cache.get(ck)
    live_scan = key == "scans" and q.get("view", [""])[0] == "secrets"
    if hit and hit[0] == sig and key != "setup" and (not live_scan or time.time() - hit[2] < 60):   # setup also reads the crontab, which has no file to watch
        title, body = hit[1]
    else:
        try:
            title, body = m.render(q, Ctx)
        except Exception as e:
            print(f"page {key} failed: {e!r}", flush=True)
            return page(name, f"<h1>{name}</h1><p>This page hit an error while reading its data. The terminal console still works: <code>./lm9edem</code></p>", section=key)
        if len(page_cache) > 200:
            page_cache.clear()
        page_cache[ck] = (sig, (title, body), time.time())
    return page(title, body, section=key, refresh=10 if q.get("auto") else 0, acts=SECTION_ACTS.get(key, ()))


page_cache = {}
SUBTABS = {"traffic": [("traffic", "All connections"), ("traffic?leak=1", "Flags sent out"), ("map", "Network map"),
                       ("timeline", "Timeline"), ("suricata", "Suricata alerts")]}


GLYPHS = {"L": "10000 10000 10000 10000 10000 10000 11111", "M": "10001 11011 10101 10101 10001 10001 10001",
          "9": "01110 10001 10001 01111 00001 00010 01100", "E": "11111 10000 10000 11110 10000 10000 11111",
          "D": "11110 10001 10001 10001 10001 10001 11110"}


def wordmark(text="LM9EDEM", px=3):
    """Pixel letters filled with a violet gradient, echoed by a mint outline offset down-right."""
    on = set()
    for k, ch in enumerate(text):
        for y, row in enumerate(GLYPHS[ch].split()):
            on |= {(k * 6 + x, y) for x, bit in enumerate(row) if bit == "1"}
    W, H = len(text) * 6 - 1, 7
    edges = []   # outline of the union of pixels: a side is drawn where the neighbour is empty
    for x, y in on:
        for dx, dy, seg in ((0, -1, (x, y, x + 1, y)), (0, 1, (x, y + 1, x + 1, y + 1)), (-1, 0, (x, y, x, y + 1)), (1, 0, (x + 1, y, x + 1, y + 1))):
            if (x + dx, y + dy) not in on:
                edges.append(seg)
    o = 0.45
    echo = "".join(f"M{a + o:.2f} {b + o:.2f}L{c + o:.2f} {d + o:.2f}" for a, b, c, d in edges)
    fill = "".join(f"M{x} {y}h1v1h-1z" for x, y in sorted(on))
    return (f"<svg width='{(W + 1) * px}' height='{(H + 1) * px}' viewBox='0 0 {W + 1} {H + 1}' role='img' aria-label='lm9edem'>"
            f"<defs><linearGradient id=wm x1=0 y1=0 x2=0 y2=1><stop offset=0 stop-color='#9b5cf6'/><stop offset=1 stop-color='#dcc4ff'/></linearGradient></defs>"
            f"<path d='{echo}' stroke='#5fd0c8' stroke-width='.12' fill='none'/><path d='{fill}' fill='url(#wm)'/></svg>")


MARK = wordmark()
# Morocco: red field #C1272D, green interlaced pentagram #006233 (vertices of a 5-point star joined every second one)
FLAG = ("<svg class=flag width='{w}' height='{h}' viewBox='0 0 90 60' role='img' aria-label='Morocco'><rect width='90' height='60' rx='4' fill='#C1272D'/>"
        "<path d='M45 17.5L52.9 41.9 32.2 26.8H57.8L37.1 41.9Z' fill='none' stroke='#006233' stroke-width='3.4' stroke-linejoin='miter'/></svg>")
FAVICON = ("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 34 34'%3E%3Crect width='34' height='34' rx='7' fill='%23141d27'/%3E"
           "%3Ctext x='17' y='25' font-family='monospace' font-size='22' font-weight='700' text-anchor='middle' fill='%235fd0c8'%3E4%3C/text%3E%3C/svg%3E")


def page(title, body, refresh=0, section="traffic", tab=None, acts=()):
    body = body.replace("<h1>", "", 1).split("</h1>", 1) if body.startswith("<h1>") else ["", body]
    badge = badges()
    links = "".join(f"<a href='/{TOKEN}/{key}'{' aria-current=page' if key == section else ''}>{name}"
                    f"{f'<span class=badge title=\'{BADGE_HELP[key]}\'>{badge[key]}</span>' if badge.get(key) else ''}</a>" for key, name in SECTIONS)
    links += f"<a href='/{TOKEN}/help'{' aria-current=page' if section == 'help' else ''}>Help</a>"
    tabs = ""
    if section in SUBTABS:
        tabs = "<nav class=tabs aria-label='views in this section'>" + "".join(
            f"<a href='/{TOKEN}/{key}'{' aria-current=page' if key == tab else ''}>{name}</a>" for key, name in SUBTABS[section]) + "</nav>"
    path = {"": "", "help": "help"}.get(section, section)
    host = os.environ.get("VULNBOX_IP", "") if "{{" not in os.environ.get("VULNBOX_IP", "{{") else "vulnbox"
    sub = (tab or "").split("?")[0] if tab and tab.split("?")[0] != section else ""
    prompt = (f"<div class=prompt aria-hidden=true><b>defense@{html.escape(host or 'vulnbox')}</b>:<i>~/lm9edem{'/' + path if path else ''}{'/' + sub if sub else ''}</i>$ "
              f"<span class=cur></span></div>")
    chips = (f"<span class='chip live'>{'refresh ' + str(refresh) + 's' if refresh else 'loaded'} {time.strftime('%H:%M:%S')}</span>"
             f"<span class=chip>localhost only</span>" + ("<span class='chip on'>actions on</span>" if args.actions else "<span class=chip>read-only</span>"))
    jp = job_panel(getattr(REQ, "job", "")) if args.actions else ""
    if jp and "class='jobpanel run'" in jp:
        refresh = 2
    err = ERRORS.get(getattr(REQ, "err", ""), "")
    jp = (f"<div class='alert crit'><b>{html.escape(err)}</b></div>" if err else "") + jp
    h1 = f"<h1 data-t='{html.escape(body[0], quote=True)}'>{body[0]}</h1>" if body[0] else "<span></span>"
    return (f"<!doctype html><!-- lm9edem defense console · made by 4ymn --><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<meta name=author content=4ymn><meta name=color-scheme content=dark><link rel=icon href=\"{FAVICON}\">"
            + (f"<meta http-equiv=refresh content={refresh}>" if refresh else "") +
            f"<title>{html.escape(title)} · lm9edem</title><style>{CSS}</style><a class=skip href='#main'>Skip to content</a>"
            f"<header class=nav><a class=logo href='/{TOKEN}/' title='lm9edem defense console'>{MARK}<small>defense<br>console</small></a>"
            f"<nav class=links aria-label=sections>{links}</nav><div class=chips>{chips}</div></header>"
            f"<div class=frame><main id=main>{prompt}<div class=head>{h1}{action_bar(acts)}</div>{jp}{tabs}{body[1]}</main>"
            f"<footer class=pagefoot><span>lm9edem defense console · offline · closes after {args.idle:.0f} min idle · nothing leaves this machine</span>"
            f"<span class=sig>built by 4ymn {FLAG.format(w=27, h=18)}</span></footer></div></html>")


SERVICE_DIRS = [d for d in os.environ.get("SERVICE_DIRS", "").split() if "{{" not in d]
ACTIONS = {  # name: (button text, argv, needs root, asks to confirm, what it does)
    "health": ("Run the health check", ["./lm9edem", "health"], False, False, "Checks config, services, backups, watchers and disk. Changes nothing."),
    "backup": ("Save a backup now", ["bash", "defense/backup.sh", "save"], False, False, "Snapshots every service folder into the backups folder."),
    "codescan": ("Scan the service code", [sys.executable, "defense/code_scan.py", *SERVICE_DIRS, "--min", "med"], False, False,
                 "Lists risky lines to read first. Changes nothing. Result appears under Scans."),
    "cve": ("Scan installed software for known bugs", ["bash", "tools/cve_scan.sh", "scan"], True, False, "Offline scan. Can take several minutes. Result appears under Scans."),
    "secrets": ("Check for shared secrets", [sys.executable, "defense/secrets_check.py", "--report", os.path.join(LOG_DIR, "secrets-report.txt")], False, False,
                "Finds secret keys and default passwords baked into the services (the same on every team's box) and writes each one's safe rotation steps. Changes nothing."),
    "harden": ("Run the full hardening", ["bash", "defense/harden_all.sh"], True, True,
               "Backs up first, applies safe kernel settings, locks SSH to keys if a key is installed, and applies the firewall when every open port is a declared service. Writes the Hardening report."),
    "fw_apply": ("Apply the firewall", ["bash", "defense/firewall.sh", "apply"], True, True,
                 "Installs the firewall rules. They remove themselves after 60 seconds unless you then press Keep the firewall rules."),
    "fw_confirm": ("Keep the firewall rules", ["bash", "defense/firewall.sh", "confirm"], True, False, "Cancels the 60-second automatic removal. Press only after checking SSH and the services still work."),
    "fw_flush": ("Remove the firewall rules", ["bash", "defense/firewall.sh", "flush"], True, True, "Removes every rule this kit added. Services stay reachable; filtering stops."),
    "block": ("Block this string in the firewall", ["bash", "defense/block.sh"], True, True,
              "Connections to your services that contain this exact string are reset. Rules revert after 60 seconds unless kept. If it also matches the checker you lose availability."),
    "block_proxy": ("Block this pattern in the filter proxy", ["bash", "defense/block.sh", "--proxy"], False, True, "Adds a regular expression to the filter proxy rules. Takes effect on the next connection."),
    "watch_start": ("Start the watchers", None, False, False,
                    "Starts the service monitor, host watchdog, alert feed, flag-leak watcher and traffic capture in the background, the same ones the terminal defense screen runs. Ones already running are left alone. The last two need root."),
    "watch_stop": ("Stop the watchers", None, False, True, "Stops the watchers this web console started. Watchers started from a terminal keep running."),
    "block_undo": ("Remove the last block rule", ["bash", "defense/block.sh", "--undo"], True, True, "Removes the most recently added line from both rule files."),
}
NEEDS_TEXT = {"block": "string", "block_proxy": "pattern"}
CARD = {"secrets": "Shared secrets", "watch_start": "Watchers on", "watch_stop": "Watchers off", "health": "Health check", "codescan": "Service code", "cve": "Installed software", "backup": "Backup", "harden": "Full hardening",
        "fw_apply": "Firewall on", "fw_confirm": "Keep the firewall", "fw_flush": "Firewall off", "block": "Firewall block",
        "block_proxy": "Proxy block", "block_undo": "Undo the last block"}
SECTION_ACTS = {"live": ("watch_start", "watch_stop"), "": ("health",), "hardening": ("harden",), "scans": ("cve", "codescan", "secrets"), "setup": ("backup",)}
jobs = {}  # id -> dict(name, proc, path, started)


REQ = threading.local()   # per request: the page path to come back to, and the job to show inline


def back_field():
    return f"<input type=hidden name=back value='{html.escape(getattr(REQ, 'back', f'/{TOKEN}/'), quote=True)}'>"


def safe_back(v):
    """Only our own pages: an absolute path under the token, no scheme, no host, no line breaks."""
    return v if v.startswith(f"/{TOKEN}/") and "//" not in v[1:] and not any(c in v for c in "\r\n\\") else f"/{TOKEN}/actions"


def with_param(path, key, value):
    return f"{path}{'&' if '?' in path else '?'}{key}={urllib.parse.quote(value)}"


ERRORS = {"short": "That text was not used: it must be 6 to 200 characters on one line. Shorter strings also match normal traffic."}


def job_panel(jid):
    """Result of an action, shown at the top of the page it was started from."""
    j = jobs.get(jid)
    if not j:
        return ""
    title = ACTIONS[j["name"]][0]
    rc = j["proc"].poll() if j["proc"] else 1
    if j["name"] in ("codescan", "secrets") and rc == 1:
        rc = 0   # both exit 1 when they found something: that is a result, not a failure
    out = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", "\n".join(tail_lines(j["path"], 100_000)[-30:]))
    if j["name"] == "codescan" and rc is not None:
        out = "\n".join(tail_lines(os.path.join(LOG_DIR, "code_scan.txt"), 20_000)[-2:]) + ("\n" + out if out.strip() else "")
    dismiss = re.sub(r"[?&]job=[0-9a-f]+", "", getattr(REQ, "full", f"/{TOKEN}/")) or f"/{TOKEN}/"
    if rc is None:
        state, tone = f"running for {time.time() - j['started']:.0f} s · this page refreshes until it finishes", "run"
    elif rc == 0:
        state, tone = "finished", "ok"
    elif j["name"] == "health" and rc == 1 and "FAIL" in out:   # the check ran and found problems: a result, not a crash
        n = out.count("FAIL")
        state, tone = f"finished · the check found {n} problem{'s' if n != 1 else ''}, each with its fix below", "bad"
    else:
        hint = " · it needs root: start the console with sudo -E ./lm9edem" if "sudo:" in out else ""
        state, tone = f"finished with problems (exit code {rc}){hint}", "bad"
    after = {"secrets": ("scans?view=secrets", "Open the shared secrets"), "harden": ("hardening", "Open the hardening report"), "cve": ("scans", "Open the scan results"), "codescan": ("scans?view=code", "Open the code list"),
             "backup": ("setup?view=backups", "See the backups"), "block": ("setup?view=rules", "See the block rules"), "block_proxy": ("setup?view=rules", "See the block rules"),
             "block_undo": ("setup?view=rules", "See the block rules")}.get(j["name"])
    links = [f"<a href='/{TOKEN}/job/{jid}'>Full output</a>"] + ([f"<a href='/{TOKEN}/{after[0]}'>{after[1]}</a>"] if after and rc is not None else [])
    keep = (f"<div class='next urgent'><b>The firewall removes itself in 60 seconds</b>Check that SSH and your services still work, then keep it.{action_bar(('fw_confirm',))}</div>"
            if j["name"] in ("fw_apply", "block") and rc == 0 else "")
    return (f"<section class='jobpanel {tone}' aria-live=polite><header><b>{html.escape(title)}</b><span>{html.escape(state)}</span>"
            f"<a class=x href='{html.escape(dismiss, quote=True)}'>Dismiss</a></header>"
            + (f"<p class=dim>Text: <code>{html.escape(j['text'])}</code></p>" if j["text"] else "")
            + f"<pre>{html.escape(out) or '(no output yet)'}</pre><footer>{' · '.join(links)}</footer>{keep}</section>")


WATCHERS = [  # name, how to tell it is running, command, needs root, log it writes
    ("Service monitor", "defense/monitor.py", [sys.executable, "defense/monitor.py"], False, "monitor.log"),
    ("Host watchdog", "defense/watch_host.py", [sys.executable, "defense/watch_host.py"], False, "watch_host.log"),
    ("Alert feed", "tools/alerts.py", [sys.executable, "tools/alerts.py", "--no-bell"], False, "alerts.log"),
    ("Flag-leak watcher", "tcpdump .* -A", ["bash", "defense/flag_watch.sh", os.environ.get("IFACE", "any")], True, "flag_watch.log"),
    ("Traffic capture", "tcpdump .* -G", ["bash", "defense/pcap_capture.sh", os.environ.get("IFACE", "any")], True, None),
    # service_healer and checker_probe are deliberately NOT root: healer only runs the docker restart command
    # from defense/restart.txt, probe only talks to our own services and writes its own probes.txt flags.
    # If their config file is empty they log a hint and exit; the console shows them as "stopped" with the hint.
    ("Service healer", "defense/service_healer.py", [sys.executable, "defense/service_healer.py"], False, "service_healer.log"),
    ("Checker probe", "defense/checker_probe.py", [sys.executable, "defense/checker_probe.py"], False, "checker_probe.log"),
]
watch_procs = {}   # watchers this console started: name -> Popen


def start_watchers():
    lines = []
    env = dict(os.environ, LOG_DIR=LOG_DIR, PYTHONUNBUFFERED="1", PCAP_DIR=os.environ.get("PCAP_DIR", args.dir))
    for name, pat, cmd, root, _ in WATCHERS:
        if running(pat):
            lines.append(f"{name}: already running"); continue
        if name == "Service monitor":
            cmd = cmd + ["--log", os.path.join(LOG_DIR, "monitor.log")] + os.environ.get("MONITOR_ARGS", "").split()
        if name == "Service healer":
            cmd = cmd + ["--log", os.path.join(LOG_DIR, "service_healer.log")]
        if name == "Checker probe":
            cmd = cmd + ["--log", os.path.join(LOG_DIR, "checker_probe.log")]
        if root and os.geteuid() != 0:
            cmd = ["sudo", "-n", "-E"] + cmd
        out = open(os.path.join(LOG_DIR, f"live-{name.split()[0].lower()}.out"), "w")
        try:
            watch_procs[name] = subprocess.Popen(cmd, cwd=KIT, env=env, stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True)
            lines.append(f"{name}: started")
        except OSError as e:
            lines.append(f"{name}: could not start ({e})")
    time.sleep(1.5)
    for name, p in list(watch_procs.items()):
        if p.poll() is not None:
            why = "needs root: start the console with sudo -E ./lm9edem" if any(w[0] == name and w[3] for w in WATCHERS) and os.geteuid() != 0 else f"stopped (exit {p.returncode})"
            lines.append(f"{name}: {why}"); del watch_procs[name]
    return lines


def stop_watchers():
    lines = []
    for name, p in list(watch_procs.items()):
        if p.poll() is None:
            try:
                os.killpg(p.pid, signal.SIGTERM); lines.append(f"{name}: stopped")
            except OSError as e:
                lines.append(f"{name}: could not stop ({e})")
        del watch_procs[name]
    return lines or ["Nothing to stop: this console has not started any watcher."]


def start_internal(name, fn):
    """Record an in-process action as a finished job, so it shows in the same result panel as the scripts."""
    jid = secrets.token_hex(5)
    path = os.path.join(LOG_DIR, f"web-job-{jid}.log")
    open(path, "w").write("\n".join(fn()) + "\n")
    done = subprocess.Popen(["true"])
    done.wait()
    jobs[jid] = dict(name=name, proc=done, path=path, started=time.time(), text="")
    with open(os.path.join(LOG_DIR, "web-actions.log"), "a") as f:
        f.write(f"{time.strftime('%F %T')} {name} ''\n")
    return jid


def pane(key, title, meta, lines, empty, big=False):
    def tone(l):
        return "c" if re.search(r"\bCRIT\b|\bLEAK\b|FLAG-OUT|\bDOWN\b", l) else "w" if re.search(r"\bWARN|MUMBLE|BLOCK", l) else "o" if re.search(r"\bUP\b|accepted|\bOK\b", l) else ""
    body = "".join(f"<span class='{tone(l)}'>{html.escape(l)}</span>\n" for l in lines) if lines else f"<span class=dim>{html.escape(empty)}</span>"
    link = (f"<a href='/{TOKEN}/live'>Back to all panes</a>" if big else f"<a href='/{TOKEN}/live?pane={key}' title='show this pane full width with more lines'>Expand</a>")
    # column-reverse makes the box start scrolled to its end, so the newest line is in view after every refresh
    return (f"<section class='term{' big' if big else ''}' id={key}><header><b>{html.escape(title)}</b><span class=tm>{meta} {link}</span></header>"
            f"<div class=scroll><pre>{body}</pre></div></section>")


PANES = ("alerts", "health", "watchdog", "leaks", "capture", "healer", "probe")


def live_page(q):
    big = q.get("pane", [""])[0] if q.get("pane", [""])[0] in PANES else ""
    n = 400 if big else 60
    state = {name: running(pat) for name, pat, *_ in WATCHERS}
    up = sum(state.values())
    log = lambda f, k=n: [re.sub(r"\x1b\[[0-9;]*[A-Za-z]|\a", "", l) for l in tail_lines(os.path.join(LOG_DIR, f), 400_000)[-k:]]
    pill = lambda name: f"<span class='pill {'up' if state[name] else 'off'}'>{'running' if state[name] else 'stopped'}</span>"
    alerts = [l for l in log("alerts.log", n * 3) if not l.startswith("         ")][-n:]
    pdir = os.environ.get("PCAP_DIR", args.dir)
    caps = sorted(glob.glob(os.path.join(pdir, "*.pcap")), key=os.path.getmtime)
    capinfo = ([f"{len(caps)} capture files, {sum(os.path.getsize(c) for c in caps) / 1e6:.1f} MB in {pdir}"]
               + [f"{os.path.basename(c)}  {os.path.getsize(c) / 1e3:8.0f} KB  written {time.time() - os.path.getmtime(c):5.0f} s ago" for c in caps[-(n - 1):]] if caps else [])
    hint = "" if up == len(WATCHERS) else (
        f"<div class='next{' urgent' if up == 0 else ''}'><b>{len(WATCHERS) - up} of {len(WATCHERS)} watchers stopped</b>"
        + ("Press Start the watchers above." if args.actions else "Start them in a terminal: <span class=cmd>sudo -E ./lm9edem up</span>") + "</div>")
    panes = {
        "alerts": ("Alerts, newest last", pill("Alert feed"), alerts, "No alerts yet."),
        "health": ("Service health", pill("Service monitor"), log("monitor.log"), "No state changes yet. Each service is listed when it first answers or fails."),
        "watchdog": ("Host watchdog", pill("Host watchdog"), log("watch_host.log"), "Nothing changed on this machine since the watchdog started."),
        "leaks": ("Flag leaks", pill("Flag-leak watcher"), log("flag_watch.log"), "No flag has left this machine towards anyone but the gameserver."),
        "capture": ("Traffic capture", pill("Traffic capture"), capinfo, "No capture files yet."),
        "healer": ("Service healer", pill("Service healer"), log("service_healer.log"), "No crashes caught yet. Edit defense/restart.txt to tell the healer how to restart each service."),
        "probe": ("Checker probe", pill("Checker probe"), log("checker_probe.log"), "No probes yet. Fill in defense/probes.txt with store/read endpoints per service so the probe can catch MUMBLE/CORRUPT."),
    }
    order = ([big] if big else []) + [k for k in PANES if k != big]
    grid = "".join(pane(k, *panes[k], big=(k == big)) for k in order)
    body = (f"<h1>Live</h1><p class=dim>The terminal defense screen, in the browser. Refreshes every 3 seconds; each pane keeps its newest line in view."
            f"{' Showing one pane full width.' if big else ''}</p>{hint}"
            f"<div class=terms>{grid}</div><p class=dim>Older lines: <a href='/{TOKEN}/alerts'>Alerts</a> · traffic details: <a href='/{TOKEN}/traffic'>Traffic</a></p>")
    return page("Live", body, refresh=3, section="live", acts=SECTION_ACTS["live"])


def action_bar(keys):
    if not args.actions or not keys:
        return ""
    return "<div class=bar>" + "".join(
        f"<form method=post action='/{TOKEN}/run/{k}'>{back_field()}<button class='{'risky' if ACTIONS[k][3] else 'quiet'}'>{html.escape(ACTIONS[k][0])}</button></form>" for k in keys) + "</div>"


def start_job(name, text=""):
    title, argv, root, _, _ = ACTIONS[name]
    cmd = list(argv) + ([text] if name in NEEDS_TEXT else [])   # argv list: the text is one argument, never parsed by a shell
    if root and os.geteuid() != 0:
        cmd = ["sudo", "-n", "-E"] + cmd
    jid = secrets.token_hex(5)
    path = os.path.join(LOG_DIR, f"web-job-{jid}.log")
    os.makedirs(LOG_DIR, exist_ok=True)
    out = open(os.path.join(LOG_DIR, "code_scan.txt"), "w") if name == "codescan" else open(path, "w")
    try:
        proc = subprocess.Popen(cmd, cwd=KIT, stdout=out, stderr=subprocess.STDOUT if name != "codescan" else open(path, "w"), stdin=subprocess.DEVNULL, start_new_session=True)
    except OSError as e:
        open(path, "w").write(f"could not start: {e}\n"); proc = None
    jobs[jid] = dict(name=name, proc=proc, path=path, started=time.time(), text=text)
    with open(os.path.join(LOG_DIR, "web-actions.log"), "a") as f:   # audit trail of everything started from the browser
        f.write(f"{time.strftime('%F %T')} {name} {text!r}\n")
    return jid


def job_page(jid):
    j = jobs[jid]
    title = ACTIONS[j["name"]][0]
    rc = j["proc"].poll() if j["proc"] else 1
    if j["name"] == "codescan" and rc == 1:
        rc = 0
    out = "\n".join(tail_lines(j["path"], 200_000)[-400:])
    out = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", out)
    if j["name"] == "codescan" and rc is not None:
        out = "\n".join(tail_lines(os.path.join(LOG_DIR, "code_scan.txt"), 20_000)[-3:]) + "\n" + out
    if rc is None:
        state = f"<p class=state>Running for {time.time() - j['started']:.0f} s…</p><p class=dim>This page refreshes by itself.</p>"
    elif rc == 0:
        state = "<p class='state good'>Finished.</p>"
    else:
        hint = " It needs root: start the console with <code>sudo -E ./lm9edem</code> and press <code>w</code>." if "sudo:" in out else ""
        state = f"<p class='state bad'>Finished with problems (exit code {rc}).</p><p>Read the output below.{hint}</p>"
    after = {"harden": ("hardening", "Open the hardening report"), "cve": ("scans", "Open the scan results"), "codescan": ("scans?view=code", "Open the code list"),
             "backup": ("setup?view=backups", "See the backups"), "block": ("setup?view=rules", "See the block rules"), "block_proxy": ("setup?view=rules", "See the block rules"),
             "block_undo": ("setup?view=rules", "See the block rules")}.get(j["name"])
    more = f"<p><a class=btn href='/{TOKEN}/{after[0]}'>{after[1]}</a></p>" if after and rc is not None else ""
    keep = (f"<div class='next urgent'><b>The firewall removes itself in 60 seconds</b>Check that SSH and your services still work, then keep it."
            f"{action_bar(('fw_confirm',))}</div>") if j["name"] in ("fw_apply", "block") and rc == 0 else ""
    body = (f"<h1>{html.escape(title)}</h1>{state}{keep}" + (f"<p>Text: <code>{html.escape(j['text'])}</code></p>" if j["text"] else "") +
            f"<h2>Output</h2><pre>{html.escape(out) or '(nothing yet)'}</pre>{more}<p><a href='/{TOKEN}/actions'>Back to actions</a></p>")
    return page(title, body, refresh=2 if rc is None else 0, section="actions")


def confirm_page(name, text, back):
    title, _, root, _, what = ACTIONS[name]
    hidden = f"<input type=hidden name=text value='{html.escape(text, quote=True)}'>" if name in NEEDS_TEXT else ""
    body = (f"<h1>{html.escape(title)}?</h1><div class='next urgent'><b>What this will do</b>{html.escape(what)}"
            + (f"<p>Text to block: <code>{html.escape(text)}</code></p>" if text else "")
            + ("<p>It runs as root on this machine.</p>" if root else "") + "</div>"
            f"<form method=post action='/{TOKEN}/run/{name}' class=bar>{hidden}<input type=hidden name=confirm value=yes>"
            f"<input type=hidden name=back value='{html.escape(back, quote=True)}'>"
            f"<button>Yes, {html.escape(title[0].lower() + title[1:])}</button> <a href='{html.escape(back, quote=True)}'>Cancel</a></form>")
    return page(title, body, section="actions")


def actions_page(error=""):
    groups = [("Watchers", ("watch_start", "watch_stop")), ("Check", ("health", "codescan", "cve", "secrets")), ("Protect", ("backup", "harden")), ("Firewall", ("fw_apply", "fw_confirm", "fw_flush")),
              ("Block an attack", ("block", "block_proxy", "block_undo"))]
    body = ["<h1>Actions</h1><p>Each button runs one of the kit's own scripts on this machine. Red-outlined ones change the box and ask you to confirm first.</p>",
            f"<div class='alert crit'><b>{html.escape(error)}</b></div>" if error else ""]
    running = [(i, j) for i, j in jobs.items() if j["proc"] and j["proc"].poll() is None]
    if running:
        body.append("<div class=next><b>Running now</b>" + "".join(f"<p><a href='/{TOKEN}/job/{i}'>{html.escape(ACTIONS[j['name']][0])}</a></p>" for i, j in running) + "</div>")
    for gname, keys in groups:
        body.append(f"<h2>{gname}</h2><div class=actgrid>")
        for k in keys:
            title, _, root, risky, what = ACTIONS[k]
            field = (f"<input name=text size=38 maxlength=200 required aria-label='{NEEDS_TEXT[k]} to block' placeholder='a {NEEDS_TEXT[k]} only the attack sends (6+ characters)'>" if k in NEEDS_TEXT else "")
            body.append(f"<div class=act><b>{CARD[k]}</b><p>{html.escape(what)}{' Needs root.' if root else ''}</p>"
                        f"<form method=post action='/{TOKEN}/run/{k}'>{back_field()}{field}<button class='{'risky' if risky else ''}'>{html.escape(title)}</button></form></div>")
        body.append("</div>")
    done = sorted(((j["started"], i, j) for i, j in jobs.items() if not j["proc"] or j["proc"].poll() is not None), reverse=True)[:8]
    if done:
        body.append("<h2>Recently run</h2><ul class=plain>" + "".join(
            f"<li><a href='/{TOKEN}/job/{i}'>{html.escape(ACTIONS[j['name']][0])}</a><span class=dim>{time.strftime('%H:%M:%S', time.localtime(t))}</span></li>" for t, i, j in done) + "</ul>")
    return page("Actions", "".join(body), section="actions")


def timeline_page():
    fl = flows()
    rows = ps.timeline(fl, args.bucket, 120)
    if not rows:
        return page("Timeline", "<h1>Traffic</h1><h3>No captured traffic yet</h3><p>Start the capture: <code>sudo -E ./lm9edem up</code></p>", tab="timeline")
    body = ["<h1>Traffic</h1>", plot(fl), "<p>One row per round, newest first. A round with flags sent out and an unusual amount of data is where to look first.</p>",
            "<div class=tablewrap><table><tr><th>round starts<th>connections<th>flags sent out<th>bytes sent out<th>per service<th>"]
    for t, n, lk, size in reversed(rows):
        inb = [f for f in fl if t <= f["ts"] < t + args.bucket]
        per = " ".join(f"<span class=tag>:{p} {sum(f['sport'] == p for f in inb)}</span>" for p in sorted({f["sport"] for f in inb}))
        body.append(f"<tr{' class=hit' if lk else ''}><td>{time.strftime('%H:%M:%S', time.localtime(t))}<td>{n}<td class={'leak' if lk else 'dim'}>{lk or '-'}<td>{size}<td>{per}"
                    f"<td><a href='/{TOKEN}/traffic?from={t:.0f}&amp;to={t + args.bucket:.0f}'>show this round</a>")
    return page("Timeline", "".join(body) + "</table></div>", tab="timeline")


def suricata_page(q):
    ev = suricata_events()
    if not ev:
        return page("Suricata alerts", "<h1>Traffic</h1><h3>No Suricata alerts</h3>"
                    f"<p>This tab reads alert events from <code>{html.escape(args.eve)}</code> and found none.</p>"
                    "<ol><li>Suricata is optional. If it is installed, run it on the game interface so it writes <code>eve.json</code>.</li>"
                    "<li>If the file is elsewhere, start the console with <code>SURICATA_EVE=/path/to/eve.json</code> set.</li>"
                    "<li>Without Suricata, the attack types on the connections come from the kit's own patterns.</li></ol>", tab="suricata")
    flows()
    sig = q.get("sig", [""])[0]
    counts = {}
    for e in ev:
        c = counts.setdefault(e["sig"], [0, e["sev"], e["cat"]]); c[0] += 1
    rows = [e for e in ev if not sig or e["sig"] == sig][::-1][:300]
    index = {(f["cip"], f["cport"], f["sip"], f["sport"]): f["id"] for f in cache["flows"]}
    body = ["<h1>Traffic</h1>", f"<p>{len(ev)} alerts from Suricata, {len(counts)} different signatures. Severity 1 is the most serious.</p><div class=cards>"]
    for name, (n, sev, cat) in sorted(counts.items(), key=lambda x: (x[1][1], -x[1][0]))[:12]:
        body.append(f"<a class='card{' hit' if sev == 1 else ''}' href='/{TOKEN}/suricata?sig={urllib.parse.quote(name)}'><b>{html.escape(name)}</b><br>"
                    f"<span class=dim>{n} times, severity {sev}{', ' + html.escape(cat) if cat else ''}</span></a>")
    body.append("</div>" + (f"<p>Showing only: <b>{html.escape(sig)}</b>. <a href='/{TOKEN}/suricata'>Show all alerts</a></p>" if sig else "") +
                "<div class=tablewrap><table><tr><th>time<th>severity<th>signature<th>from<th>to<th>connection")
    for e in rows:
        fid = index.get((e["src"], e["sp"], e["dst"], e["dp"])) or index.get((e["dst"], e["dp"], e["src"], e["sp"]))
        link = f"<a href='/{TOKEN}/flow/{fid}'>open the connection</a>" if fid else "<span class=dim>not in the captures</span>"
        body.append(f"<tr{' class=hit' if e['sev'] == 1 else ''}><td>{html.escape(e['ts'][11:])}<td>{e['sev']}<td>{html.escape(e['sig'])}"
                    f"<td>{html.escape(e['src'])}:{e['sp']}<td>{html.escape(e['dst'])}:{e['dp']}<td>{link}")
    return page("Suricata alerts", "".join(body) + "</table></div>" + ("<p class=dim>Showing the newest 300.</p>" if len(rows) == 300 else ""), tab="suricata")


def probe(port):
    for host in ("127.0.0.1", os.environ.get("VULNBOX_IP", "")):
        if host and "{{" not in host:
            try:
                socket.create_connection((host, int(port)), timeout=0.4).close()
                return True
            except (OSError, ValueError):
                pass
    return False


def running(pattern):
    try:
        return subprocess.run(["pgrep", "-f", pattern], capture_output=True, timeout=3).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def recent_alerts(n=6):
    """Newest WARN/CRIT entries of alerts.log as dicts(time, sev, src, text, why, do)."""
    out = []
    for line in tail_lines(os.path.join(LOG_DIR, "alerts.log"), 200_000)[-600:]:
        m = re.match(r"(\d\d:\d\d:\d\d) (CRIT|WARN)\s+\[([^\]]+)\] (.*)", line)
        if m:
            out.append(dict(time=m.group(1), sev=m.group(2), src=m.group(3), text=re.sub(r"^(WARN|CRIT) ", "", m.group(4)), why="", do=""))
        elif out and line.startswith("         why: "):
            out[-1]["why"] = line[14:]
        elif out and line.startswith("         do:  "):
            out[-1]["do"] = line[14:]
    return out[-n:][::-1]


def alert_html(a):
    return (f"<div class='alert{' crit' if a['sev'] == 'CRIT' else ''}'><span class=t>{a['time']}</span><b>{html.escape(a['text'])}</b>"
            + (f"<div>{html.escape(a['why'])}</div>" if a["why"] else "") + (f"<div class=do>{html.escape(a['do'])}</div>" if a["do"] else "") + "</div>")


import sla  # shared with the terminal console
_wave = []


def waving_flag():
    """The animated flag (tools/ascii_flag.py), built once per run; empty if the tool is missing."""
    if not _wave:
        try:
            sys.path.insert(0, os.path.join(KIT, "tools"))
            import ascii_flag
            _wave.append(ascii_flag.css_animation())
        except Exception as e:
            print(f"flag animation unavailable: {e}", flush=True)
            _wave.append("")
    return _wave[0]


def sla_history(ports, n=30, live=None):
    tick = float(os.environ.get("TICK_SECONDS", 120) or 120)
    return sla.history(ports, os.path.join(LOG_DIR, "monitor.log"), tick, n, live, start=sla.round_start()), tick


def scoreboard(ports, live):
    n = 30
    hist, tick = sla_history(ports, n, live)
    lanes = []
    for p in ports:
        row = hist[p]
        pct = f"{sla.percent(row)}%" if sla.percent(row) is not None else "–"
        label = {"up": "answering", "down": "not answering", "mumble": "answering but failing checks", None: "no data"}
        starts = sla.bounds(tick, n, time.time(), sla.round_start())
        cells = "".join(f"<i class='{c or ''}{' now' if k == n - 1 else ''}' title='{time.strftime('%H:%M', time.localtime(starts[k]))}: {label[c]}'></i>"
                        for k, c in enumerate(row))
        lanes.append(f"<div class=lane><div class=name>Port {p}<small>{'answering now' if live[p] else 'down now'}</small></div>"
                     f"<div class=cells style='--n:{n}' role=img aria-label='port {p}, last {n} rounds'>{cells}</div>"
                     f"<div class=pct>{pct}<small>available</small></div></div>")
    fmt = lambda t: time.strftime("%H:%M", time.localtime(t))
    return (f"<section class=board aria-label='availability per round'><header><b>Availability, round by round</b>"
            f"<span>last {n} rounds of {tick:.0f} s{(lambda st: f', round {int((time.time() - st) // tick) + 1} now' if st else ', counted back from now (set ROUND_START to match real rounds)')(sla.round_start())}"
            f" · the outlined cell is the round in progress</span></header>"
            + "".join(lanes) +
            f"<div class=axis><span>{fmt(sla.bounds(tick, n, time.time(), sla.round_start())[0])}</span><span>now</span></div>"
            "<div class=legend><span><i style='background:#3fae70'></i>answering</span><span><i style='background:#e3a312'></i>answering but failing checks</span>"
            "<span><i style='background:#ff5d5d'></i>not answering</span><span><i style='background:#1a1f25'></i>no data (monitor was not running)</span></div></section>")


def weak_secrets():
    """Weak secrets in the last report written by the checker (hardening or a button run); 0 if none or no report."""
    m = re.search(r"\d+ secrets? in \d+ services?, (\d+) weak", "\n".join(tail_lines(os.path.join(LOG_DIR, "secrets-report.txt"), 4000)[-3:]))
    return int(m.group(1)) if m else 0


def panel(title, meta, inner, open_=True):
    return f"<details class=panel{' open' if open_ else ''}><summary>{title}<span class=meta>{meta}</span></summary><div class=in>{inner}</div></details>"


def stat(href, label, value, hint, tone=""):
    return f"<a class='stat {tone}' href='/{TOKEN}/{href}'><div class=k>{label}</div><div class=v>{value}</div><div class=h>{hint}</div></a>"


def overview():
    fl = flows()
    ports = [p for p in os.environ.get("SERVICE_PORTS", "").split() if p.isdigit()]
    state = {p: probe(p) for p in ports}
    down = [p for p in ports if not state[p]]
    watchers = [("Service monitor", running("defense/monitor.py")), ("Host watchdog", running("defense/watch_host.py")),
                ("Flag-leak watcher", running("tcpdump .* -A")), ("Traffic capture", running("tcpdump .* -G")), ("Alert feed", running("tools/alerts.py"))]
    wup = sum(ok for _, ok in watchers)
    leaks = sum(f["leaked"] for f in fl)
    b = badges()
    unset = not ports or any("{{" in os.environ.get(k, "{{") for k in ("VULNBOX_IP", "FLAG_REGEX"))
    report = os.path.join(LOG_DIR, "hardening-report.txt")
    hardened = os.path.exists(report)
    todo = sum(l.startswith("  NEEDS-HUMAN") for l in tail_lines(report, 400_000)) if hardened else 0
    # the headline answers "are we losing points right now?"
    if not ports:
        head = "<p class=state>No services are configured yet.</p>"
    elif down:
        what = "Your service is" if len(ports) == 1 else f"{len(down)} of {len(ports)} services {'is' if len(down) == 1 else 'are'}"
        head = f"<p class='state bad'>{what} not answering.</p><p>Every round this lasts costs availability points.</p>"
    else:
        head = f"<p class='state good'>{'Your service is' if len(ports) == 1 else f'All {len(ports)} services are'} answering.</p>"
    # one next step, most urgent first; with actions on it is a real button
    def step(urgent, title, text, cmd="", act="", link=""):
        btn = action_bar((act,)) if act and args.actions else ""
        return (f"<div class='next{' urgent' if urgent else ''}'><b>{html.escape(title)}</b>{html.escape(text)}"
                + (f"<div class=cmd>{html.escape(cmd)}</div>" if cmd and not btn else "") + (f"<div style='margin-top:.6rem'>{btn}</div>" if btn else "") + link + "</div>")
    if down:
        box = step(True, f"Bring the service on port {down[0]} back", "Restart it. If a patch broke it, restore the last backup. In a terminal:", "defense/backup.sh list")
    elif unset:
        box = step(False, "Fill in the config", "The console needs your box address, service ports and flag format. In a terminal:", "./lm9edem      then press g")
    elif not hardened:
        box = step(False, "Run the full hardening", "It backs up first, applies only what is safe, and writes a report.", "sudo -E ./lm9edem up", "harden")
    elif wup < 4:
        box = step(False, "Start the watchers", "Some watchers are stopped, so attacks would go unnoticed. In a terminal:", "sudo -E ./lm9edem up")
    elif leaks:
        box = step(True, f"Review {leaks} connection{'s' if leaks != 1 else ''} where a flag was sent out", "Find which ones are not the checker, then block and patch.",
                   link=f"<div style='margin-top:.6rem'><a class=btn href='/{TOKEN}/traffic?leak=1'>Review flags sent out</a></div>")
    elif weak_secrets():
        n = weak_secrets()
        box = step(True, f"Rotate {n} weak shared secret{'s' if n != 1 else ''}", "They are the same on every team's box, so anyone can forge sessions or tokens with them. Each one comes with safe rotation steps.",
                   link=f"<div style='margin-top:.6rem'><a class=btn href='/{TOKEN}/scans?view=secrets'>Open the shared secrets</a></div>")
    elif todo:
        box = step(False, f"{todo} hardening item{'s' if todo != 1 else ''} still need a person", "Each one comes with its command.",
                   link=f"<div style='margin-top:.6rem'><a class=btn href='/{TOKEN}/hardening'>Open the hardening list</a></div>")
    else:
        box = (f"<div class=calm>{waving_flag()}<div>" + step(False, "Nothing needs you right now", "Keep this page open; it refreshes every 10 seconds.") + "</div></div>")
    stats = "<div class=stats>" + "".join((
        stat("#services", "Services answering", f"{len(ports) - len(down)}/{len(ports)}" if ports else "–", "port by port below", "bad" if down else "ok" if ports else ""),
        stat("traffic?leak=1", "Flags sent out", leaks, "in captured traffic", "bad" if leaks else "ok"),
        stat("alerts", "Critical alerts", b.get("alerts", 0), "among the latest", "bad" if b.get("alerts") else "ok"),
        stat("#watchers", "Watchers running", f"{wup}/{len(watchers)}", "they raise the alerts", "ok" if wup == len(watchers) else "warn"),
        stat("hardening", "Hardening to do", todo if hardened else "–", "items needing a person" if hardened else "not run yet", "warn" if todo or not hardened else "ok"),
        stat("scans", "Critical known bugs", b.get("scans", 0), "in installed software", "bad" if b.get("scans") else "ok"))) + "</div>"
    try:
        du = shutil.disk_usage(KIT); pct = 100 * du.used // du.total
    except OSError:
        pct = 0
    bks = sorted(glob.glob(os.path.join(Ctx.backup_dir, "*.tgz")), key=os.path.getmtime)
    newest = time.strftime("%H:%M", time.localtime(os.path.getmtime(bks[-1]))) if bks else "never"
    svc = "".join(f"<li><span>Port {p}</span><span class='pill {'up' if state[p] else 'down'}'>{'answering' if state[p] else 'not answering'}</span></li>" for p in ports) or "<li class=dim>None configured. Fill in the config.</li>"
    wat = "".join(f"<li><span>{n}</span><span class='pill {'up' if ok else 'off'}'>{'running' if ok else 'stopped'}</span></li>" for n, ok in watchers)
    net = (f"<ul class=plain><li><span>Backups</span><span>{len(bks)}, newest at {newest}</span></li>"
           f"<li><span>Hardening report</span><span>{'written' if hardened else 'not run yet'}</span></li>"
           f"<li><span>Disk used</span><span>{pct}%</span></li></ul><div class=meter><i class='{'hot' if pct >= 90 else ''}' style='width:{pct}%'></i></div>"
           f"<p style='margin-top:.7rem'><a href='/{TOKEN}/setup?view=backups'>See the backups</a></p>")
    al = recent_alerts()
    alerts = "".join(alert_html(a) for a in al) or "<p class=dim>No warnings yet.</p>"
    rounds = (plot(fl) + f"<p><a href='/{TOKEN}/timeline'>Open the timeline</a></p>") if fl else "<p class=dim>No captured traffic yet. The capture starts with the watchers.</p>"
    left = (f"<div class=col><div id=services>{panel('Services', f'{len(ports) - len(down)} of {len(ports)} answering' if ports else 'none configured', f'<ul class=plain>{svc}</ul>')}</div>"
            f"<div id=watchers>{panel('Watchers', f'{wup} of {len(watchers)} running', f'<ul class=plain>{wat}</ul>', wup < len(watchers))}</div>"
            f"{panel('Safety net', f'{len(bks)} backups', net, False)}</div>")
    right = (f"<div class=col>{panel('Latest warnings', f'{len(al)} shown', alerts + f'<p><a href=/{TOKEN}/alerts>See all alerts</a></p>')}"
             f"{panel('Traffic by round', f'{len(fl)} connections captured', rounds, bool(fl))}</div>")
    board = scoreboard(ports, state) if ports else ""
    return page("Overview", f"<h1>Overview</h1>{head}{board}{box}{stats}<div class=dash>{left}{right}</div>", refresh=10, section="", acts=SECTION_ACTS[""])


HELP = """<h1>How to read this</h1>
<p>Every row is one <b>connection</b> somebody made to one of your services. The checker makes them, other teams make them.</p>
<ol>
<li><b>Stolen flags</b> (red <span class=leak>FLAG-OUT</span>): the service sent a flag back in that connection. The checker also reads flags, so not every red row is an attack.</li>
<li>Open a red row. The <b>request</b> on the left is what the client sent; the <b>response</b> on the right is what your service answered.</li>
<li><b>Attack type</b> names the kind of attack when the request matches a known pattern. No type usually means a logic bug: the request looks normal but asks for something it should not get.</li>
<li>Press <b>compare</b> next to a normal connection. Red lines are only in the suspicious request: that difference is the attack.</li>
<li>Copy a string from that difference into the <b>block</b> command at the bottom. Watch the scoreboard for one round. If your service status drops, run the undo line.</li>
<li>Blocking buys time. The real fix is patching the service code.</li>
</ol>
<p class=dim>Words: <b>port</b> = which service · <b>in / out</b> = bytes received / sent · <b>tag</b> = your own label, shared with teammates · <b>round</b> = one tick of the game.</p>"""


def stamp(f):
    return time.strftime("%H:%M:%S", time.localtime(f["ts"]))


def tags(f):
    return ("".join(f"<span class=tag>{html.escape(n)}</span>" for n in f["nature"])
            + "".join(f"<span class='tag ids'>suricata: {html.escape(n)}</span>" for n in f["ids"])
            + "".join(f"<span class='tag mine'>{html.escape(n)}</span>" for n in f["tags"]))


def plot(fl, n=48):
    """Inline SVG on a fixed scale of n rounds ending at the newest capture, so bars keep their size however
    many rounds exist. Grey = connections, red = connections where a flag was sent out, teal line = bytes out."""
    if not fl:
        return ""
    b = args.bucket
    t1 = int(max(f["ts"] for f in fl) // b)
    cnt, leak, size = [0] * n, [0] * n, [0] * n
    for f in fl:
        i = n - 1 - (t1 - int(f["ts"] // b))
        if 0 <= i < n:
            cnt[i] += 1; leak[i] += f["leaked"]; size[i] += len(f["s2c"])
    slot, H, mc, ms = 10, 60, max(cnt) or 1, max(size) or 1
    t0 = lambda i: (t1 - (n - 1 - i)) * b
    parts = [f"<line x1='0' y1='{H}' x2='{n * slot}' y2='{H}' stroke='#252b32' stroke-width='1'/>"]
    for i in range(n):
        x = i * slot + 1.5
        if not cnt[i]:
            continue
        h, hl = max(2, cnt[i] * H / mc), leak[i] * H / mc
        tip = f"{time.strftime('%H:%M', time.localtime(t0(i)))}: {cnt[i]} connections, {leak[i]} with a flag sent out, {size[i]} bytes out. Click to show only this round."
        parts.append(f"<a href='/{TOKEN}/traffic?from={t0(i):.0f}&amp;to={t0(i) + b:.0f}'><title>{tip}</title>"
                     f"<rect x='{i * slot}' y='0' width='{slot}' height='{H}' fill='transparent'/>"
                     f"<rect x='{x:.1f}' y='{H - h:.1f}' width='7' height='{h:.1f}' rx='1' fill='#3a434c'/>"
                     + (f"<rect x='{x:.1f}' y='{H - hl:.1f}' width='7' height='{hl:.1f}' rx='1' fill='#ff5d5d'/>" if leak[i] else "") + "</a>")
    pts = " ".join(f"{i * slot + 5},{H - size[i] * (H - 4) / ms:.1f}" for i in range(n) if cnt[i])
    if pts.count(" ") >= 1:
        parts.append(f"<polyline points='{pts}' fill='none' stroke='#5fd0c8' stroke-width='1.5' vector-effect='non-scaling-stroke'/>")
    fmt = lambda t: time.strftime("%H:%M", time.localtime(t))
    return (f"<svg class=plot viewBox='0 -2 {n * slot} {H + 3}' width='100%' height='90' preserveAspectRatio='none' role='img' "
            f"aria-label='connections per round over the last {n} rounds'>{''.join(parts)}</svg>"
            f"<div class=axis><span>{fmt(t0(0))}</span><span>{n} rounds of {b:.0f} s</span><span>{fmt(t0(n - 1) + b)}</span></div>"
            f"<p class=dim>Grey bars = connections per round, <span class=leak>red = a flag was sent out</span>, "
            f"<span style='color:#5fd0c8'>mint line = bytes sent out</span>. Click a bar to see only that round.</p>")


def list_page(q):
    fl = flows()
    g = lambda k: q.get(k, [""])[0]
    port, only, rx, nat, tag, auto = g("port"), g("leak"), g("q"), g("nature"), g("tag"), g("auto")
    try:
        t_from, t_to = float(g("from") or 0), float(g("to") or 0)
    except ValueError:
        t_from = t_to = 0
    try:
        grep = re.compile(rx.encode(), re.I | re.S) if rx else None
        err = ""
    except re.error as e:
        grep, err = None, f"<p class=leak>That search pattern is not valid: {html.escape(str(e))}</p>"
    if not fl:
        return page("Traffic", f"<h1>Traffic</h1><h3>No captured traffic yet</h3><p>This page reads capture files from <b>{html.escape(args.dir)}</b> and found none.</p>"
                    "<ol><li>On the vulnbox, start the capture: <code>sudo -E ./lm9edem up</code> (or menu <b>3</b> in <code>./lm9edem</code>).</li>"
                    "<li>Wait one round, then reload this page.</li></ol>", refresh=10, tab="traffic")
    rows = [f for f in fl if (not port or str(f["sport"]) == port) and (not only or f["leaked"])
            and (not grep or grep.search(f["c2s"]) or grep.search(ps.http_decode(f["s2c"])) or grep.search(f["cip"].encode())) and (not nat or nat in f["nature"])
            and (not tag or tag in f["tags"]) and (not t_to or t_from <= f["ts"] < t_to)]
    alltags = sorted({t for f in fl for t in f["tags"]})
    ports = sorted({f["sport"] for f in fl})
    natures = sorted({n for f in fl for n in f["nature"]})
    opt = lambda vals, cur: "".join(f"<option{' selected' if str(v) == cur else ''}>{html.escape(str(v))}</option>" for v in vals)
    cards = "".join(
        f"<a class='card{' hit' if any(f['leaked'] for f in fl if f['sport'] == p) else ''}' href='/{TOKEN}/traffic?port={p}&amp;leak=1'><b>service on port {p}</b><br>"
        f"<span class={'leak' if sum(f['leaked'] for f in fl if f['sport'] == p) else 'dim'}>{(lambda k: f"{k} flag{'s' if k != 1 else ''} sent out")(sum(f['leaked'] for f in fl if f['sport'] == p))}</span>"
        f" <span class=dim>· {sum(f['sport'] == p for f in fl)} connections · {sum(bool(f['nature']) for f in fl if f['sport'] == p)} known attack patterns</span></a>" for p in ports)
    keep = urllib.parse.urlencode({k: v[0] for k, v in q.items() if k != "auto" and v[0]})
    live = (f"<a href='/{TOKEN}/traffic?{keep}'>stop auto-refresh</a>" if auto else f"<a href='/{TOKEN}/traffic?{keep}{'&' if keep else ''}auto=1'>auto-refresh every 5 s</a>").replace("&", "&amp;")
    active = [x for x in (port and f"port {port}", only and "flag sent out", nat, tag and f"tag {tag}", rx and f"search “{rx}”",
                          t_to and f"{time.strftime('%H:%M:%S', time.localtime(t_from))}–{time.strftime('%H:%M:%S', time.localtime(t_to))}") if x]
    form = (f"<form class=filters><select name=port aria-label=service><option value=''>every service</option>{opt(ports, port)}</select> "
            f"<select name=nature aria-label='attack type'><option value=''>any attack type</option>{opt(natures, nat)}</select> "
            f"<select name=tag aria-label=tag><option value=''>any tag</option>{opt(alltags, tag)}</select> "
            f"<label title='the service answered with a flag in this connection'><input type=checkbox name=leak value=1{' checked' if only else ''}> a flag was sent out</label> "
            f"<input name=q size=30 aria-label=search placeholder='search text or an address' value='{html.escape(rx, quote=True)}'> "
            f"<button>show</button> <a href='/{TOKEN}/traffic'>clear</a> &nbsp; {live}</form>{err}")
    leaks = sum(f["leaked"] for f in fl)
    combo = ps.combo_label(bool(only), port, nat)
    if combo:
        active.append("⇒ " + combo)
    body = ["<h1>Traffic</h1>", f"<div class=cards>{cards}</div>", plot(fl), form,
            f"<p class=dim>{'showing (all must match): ' + html.escape(' AND '.join(active)) + ' — ' if active else ''}{len(rows)} of {len(fl)} connections · {leaks} with a flag sent out · newest first · {cache['nfiles']} capture files</p>"]
    if not rows:
        body.append(f"<p>Nothing matches these filters. <a href='/{TOKEN}/traffic'>Show everything</a>.</p>")
    else:
        body.append("<div class=tablewrap><table><tr><th>time<th>from<th title='which service'>port<th title='bytes received'>in<th title='bytes sent back'>out"
                    "<th title='the service answered with a flag'>flag<th title='known attack pattern, Suricata alert, or your tag'>attack type / tags<th>the request starts with")
    for f in reversed(rows[-500:]):
        first = show(f["c2s"][:90]).split("\n")[0]
        body.append(f"<tr{' class=hit' if f['leaked'] else ''}><td><a href='/{TOKEN}/flow/{f['id']}'>{stamp(f)}</a><td>{html.escape(f['cip'])}:{f['cport']}<td>{f['sport']}"
                    f"<td>{len(f['c2s'])}<td>{len(f['s2c'])}<td class=leak>{'FLAG-OUT' if f['leaked'] else ''}<td>{tags(f)}<td class='dim req'>{first}")
    return page("connections", "".join(body) + ("</table></div>" if rows else "") + ("<p class=dim>showing the newest 500; narrow the filters to see older ones</p>" if len(rows) > 500 else ""),
                refresh=5 if auto else 0, tab="traffic?leak=1" if only and not (port or rx or nat or tag or t_to) else "traffic")


def map_page():
    fl, names = flows(), ps.host_names(args.hosts)
    body = ["<h1>Traffic</h1><p class=dim>Who reached which service. Red = that address received a flag; the checker reads flags too, so red is only an attacker if it is not the gameserver.</p>"]
    for port, total, leaks, clients in ps.network(fl):
        body.append(f"<h4>service on port {port} &nbsp; <span class=dim>{total} connections · </span><span class={'leak' if leaks else 'dim'}>{leaks} flags sent out</span></h4>"
                    "<table><tr><th>address<th>name<th>connections<th>flags received<th>attack types seen<th>")
        for c, n, lk, kinds in clients:
            body.append(f"<tr><td>{html.escape(c)}<td>{html.escape(names.get(c, ''))}<td>{n}<td class={'leak' if lk else 'dim'}>{lk or '-'}"
                        f"<td>{''.join(f'<span class=tag>{html.escape(k)}</span>' for k in kinds)}"
                        f"<td><a href='/{TOKEN}/traffic?port={port}&amp;q={urllib.parse.quote(c)}'>show connections</a>")
        body.append("</table>" + ("<p class=dim>Only one address for everything: traffic is NATed through a router, so the address identifies nobody.</p>" if len(clients) == 1 else ""))
    body.append(f"<p class=dim>Name the hosts: put <code>&lt;ip&gt; &lt;name&gt;</code> lines in <code>{html.escape(args.hosts)}</code>.</p>")
    return page("Network map", "".join(body) if fl else "<h1>Traffic</h1><p>No captured traffic yet.</p>", tab="map")


def flow_page(i, hexview=False):
    fl = flows()
    f = cache["by_id"][i]
    same = [g for g in fl if g["sport"] == f["sport"] and g["id"] != i]
    # most useful comparison: flows on the same port that did NOT leak (likely the checker / normal use), nearest in time
    first = lambda g: g["c2s"].split(b"\n", 1)[0][:120]
    like = lambda g: difflib.SequenceMatcher(None, first(f), first(g)).ratio()
    others = sorted(same, key=lambda g: (g["leaked"], -round(like(g), 1), abs(g["ts"] - f["ts"])))[:6]
    cmp_links = " ".join(f"<a href='/{TOKEN}/diff/{i}/{g['id']}' title='{html.escape(first(g).decode('latin-1'), quote=True)}'>{stamp(g)} :{g['cport']} "
                         f"{html.escape(first(g)[:24].decode('latin-1'))}{' (leak)' if g['leaked'] else ''}</a>" for g in others) or "<span class=dim>no other flow on this port</span>"
    kinds = tags(f) or "<span class=dim>No known pattern. Probably a logic bug: the request looks normal but gets something it should not. Compare it with a normal one.</span>"
    leaks = [g for g in fl if g["leaked"] and g["sport"] == f["sport"]]
    pos = next((n for n, g in enumerate(leaks) if g["id"] == i), None)
    back = f"<a href='/{TOKEN}/traffic?port={f['sport']}&amp;leak=1'>Back to flags sent out on port {f['sport']}</a>"
    step = ""
    if pos is not None:
        step = ("<span class=bar>" + (f"<a class='btn ghost' href='/{TOKEN}/flow/{leaks[pos - 1]['id']}'>Earlier one</a>" if pos > 0 else "")
                + f"<span class=dim>{pos + 1} of {len(leaks)}</span>"
                + (f"<a class='btn ghost' href='/{TOKEN}/flow/{leaks[pos + 1]['id']}'>later one</a>" if pos + 1 < len(leaks) else "") + "</span>")
    nat_note = "<br><span class=dim>Loopback or shared address: traffic may be NATed, so the address identifies nobody.</span>" if f["cip"].startswith("127.") else ""
    verdict = (f"<div class='verdict hit'>FLAG-OUT · your service sent a flag in this connection. If it is not the checker, this attack works.</div>"
               if f["leaked"] else "<div class=verdict>No flag left in this connection.</div>")
    mytags = "".join(f"<span class='tag mine'>{html.escape(t)}</span>" for t in f["tags"]) or "<span class=dim>none yet</span>"
    seg = (f"<nav class=seg aria-label='how to show the data'><a href='/{TOKEN}/flow/{i}'{'' if hexview else ' aria-current=page'}>Plain text</a>"
           f"<a href='/{TOKEN}/flow/{i}?hex=1'{' aria-current=page' if hexview else ''}>Hex</a></nav>")
    body = (f"<div class=toolbar><span>{back}</span>{step}</div>"
            f"<div class=case>{verdict}<div class=who>{stamp(f)} · {html.escape(f['cip'])}:{f['cport']} to service :{f['sport']}</div>"
            f"<dl class=facts><dt>Attack type</dt><dd>{kinds}</dd>"
            f"<dt>Came from</dt><dd>{html.escape(f['cip'])}{nat_note}</dd>"
            f"<dt>Compare with</dt><dd>{cmp_links} <span class=dim>(normal connections first: red lines in the comparison are the attack)</span></dd>"
            f"<dt>Your tags</dt><dd>{mytags}<form method=post action='/{TOKEN}/tag/{i}'><input name=tag size=24 maxlength=40 aria-label='new tag' placeholder='e.g. svc1-sqli'>"
            f"<button class=quiet>Add tag</button><button name=clear value=1>Clear tags</button>"
            f"<span class=dim>Teammates on the same SSH tunnel can open this exact address.</span></form></dd></dl></div>"
            f"<div class=toolbar><b>Captured data</b>{seg}</div>"
            f"<div class=split><section class=pane><header>Request<span>{len(f['c2s'])} bytes · client to service</span></header><pre>{body_view(f['c2s'], hexview)}</pre></section>"
            f"<section class=pane><header>Response<span>{len(f['s2c'])} bytes · service to client</span></header><pre>{body_view(f['s2c'], hexview)}</pre></section></div>"
            f"<div class='next{' urgent' if f['leaked'] else ''}'><b>What to do with this connection</b>"
            f"<ol><li>Compare it with a normal connection (links above).</li><li>Pick a string that only this request contains.</li>"
            f"<li>Block that string{' with the box below' if args.actions else ' with one of the commands below'}.</li><li>Watch the scoreboard for one round; undo if your service status drops.</li>"
            f"<li>Patch the service code. Blocking only buys time.</li></ol></div>"
            + (f"<div class=act><b>Block from here</b><p>Paste a string from the request above that normal use never sends. You will be asked to confirm.</p>"
               f"<form method=post action='/{TOKEN}/run/block'>{back_field()}<input name=text size=38 maxlength=200 required aria-label='string to block' placeholder='string only the attack sends (6+ characters)'>"
               f"<button class=risky>Block this string in the firewall</button></form></div>" if args.actions else "") +
            f"<details><summary>Block commands for a terminal</summary>"
            f"<pre>sudo defense/block.sh '&lt;string&gt;'        # firewall, auto-reverts in 60 s unless confirmed\n"
            f"defense/block.sh --proxy '&lt;regex&gt;'      # filter proxy, live\ndefense/block.sh --undo                  # if SLA drops</pre></details>")
    return page(f"Connection {stamp(f)}", "<h1>Traffic</h1>" + body, tab="traffic?leak=1" if f["leaked"] else "traffic")


def diff_page(a, b):
    flows()
    fa, fb = cache["by_id"][a], cache["by_id"][b]
    out = []
    for name, key in (("request", "c2s"), ("response", "s2c")):
        la = ps.http_decode(fa[key])[:20000].decode("latin-1").replace("\r\n", "\n").split("\n")
        lb = ps.http_decode(fb[key])[:20000].decode("latin-1").replace("\r\n", "\n").split("\n")
        lines = []
        for l in difflib.unified_diff(la, lb, f"{stamp(fa)} first", f"{stamp(fb)} second", lineterm="", n=3):
            esc = show(l.encode("latin-1"))
            cls = "add" if l.startswith("+") and not l.startswith("+++") else "del" if l.startswith("-") and not l.startswith("---") else "dim" if l.startswith("@@") else ""
            lines.append(f"<span class={cls}>{esc}</span>" if cls else esc)
        out.append(f"<b>{name}</b><pre>{chr(10).join(lines) or '<span class=dim>identical</span>'}</pre>")
    head = (f"<h3>compare <a href='/{TOKEN}/flow/{a}'>first</a> ({stamp(fa)}{', leak' if fa['leaked'] else ''}) with "
            f"<a href='/{TOKEN}/flow/{b}'>second</a> ({stamp(fb)}{', leak' if fb['leaked'] else ''})</h3>"
            f"<p class=dim>red = only in the first, green = only in the second. What the leaking request has and the normal one lacks is your filter string.</p>")
    return page("Compare", "<h1>Traffic</h1>" + head + "".join(out), tab="traffic")


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def send(self, code, body):
        data = body.encode()
        self.send_response(code)
        for k, v in (("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(data))), ("Cache-Control", "no-store"),
                     ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "same-origin"),
                     ("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'")):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        global last_hit
        u = urllib.parse.urlsplit(self.path)
        parts = [p for p in u.path.split("/") if p]
        # constant-time token check; a wrong or missing token gets the same bare 404 as any other path
        if not parts or not secrets.compare_digest(parts[0], TOKEN) or not local_host(self):
            return self.send(404, "not found")
        last_hit = time.time()
        q0 = urllib.parse.parse_qs(u.query)
        REQ.job = q0.get("job", [""])[0] if re.fullmatch(r"[0-9a-f]{10}", q0.get("job", [""])[0]) else ""
        REQ.err = q0.get("err", [""])[0]
        keep = urllib.parse.urlencode([(k, v) for k, vs in q0.items() if k not in ("job", "err") for v in vs])
        REQ.back = u.path + (f"?{keep}" if keep else "")
        REQ.full = REQ.back if not REQ.job else with_param(REQ.back, "job", REQ.job)
        try:
            if len(parts) == 2 and parts[1] == "timeline":
                return self.send(200, timeline_page())
            if len(parts) == 2 and parts[1] == "suricata":
                return self.send(200, suricata_page(urllib.parse.parse_qs(u.query)))
            if len(parts) == 2 and parts[1] == "live":
                return self.send(200, live_page(q0))
            if args.actions and len(parts) == 2 and parts[1] == "actions":
                return self.send(200, actions_page())
            if args.actions and len(parts) == 3 and parts[1] == "job":
                return self.send(200, job_page(parts[2]))
            if len(parts) == 1:
                return self.send(200, overview())
            if len(parts) == 2 and parts[1] == "traffic":
                return self.send(200, list_page(urllib.parse.parse_qs(u.query)))
            if len(parts) == 2 and parts[1] in MODULES:
                return self.send(200, module_page(parts[1], urllib.parse.parse_qs(u.query)))
            if len(parts) == 2 and parts[1] == "help":
                head, rest = HELP.split("</h1>", 1)
                return self.send(200, page("How to read this", f"{head}</h1><div class=helpgrid><div>{rest}</div><div class=helpflag>{waving_flag()}</div></div>", section="help"))
            if len(parts) == 3 and parts[1] == "flow":
                return self.send(200, flow_page(parts[2], "hex=1" in u.query))
            if len(parts) == 2 and parts[1] == "map":
                return self.send(200, map_page())
            if len(parts) == 4 and parts[1] == "diff":
                return self.send(200, diff_page(parts[2], parts[3]))
        except (ValueError, IndexError, KeyError) as e:
            # unknown ids end up here as a plain 404; anything else is a bug and must show in the server log
            if not (isinstance(e, KeyError) and len(parts) == 3 and parts[1] in ("flow", "job", "diff")):
                print(f"page error on {u.path.split('/', 2)[-1]}: {e!r}", flush=True)
                import traceback; traceback.print_exc()
        self.send(404, "not found")


def local_host(h):
    """Only answer when the browser addressed us as loopback: stops another site's page from reaching the console by name tricks."""
    host = h.headers.get("Host", "").rsplit(":", 1)[0].strip("[]")
    origin = h.headers.get("Origin")
    ok_origin = origin is None or urllib.parse.urlsplit(origin).hostname in ("127.0.0.1", "localhost", "::1")
    return host in ("127.0.0.1", "localhost", "::1") and ok_origin


def do_POST(self):
    global last_hit
    parts = [p for p in urllib.parse.urlsplit(self.path).path.split("/") if p]
    if len(parts) != 3 or not secrets.compare_digest(parts[0], TOKEN) or parts[1] not in ("tag", "run", "fx") or not local_host(self):
        return self.send(404, "not found")
    last_hit = time.time()
    # bugs tab (fx) can carry larger forms (manual add + description); still well under any abuse threshold
    body_cap = 20000 if parts[1] == "fx" else 2000
    form = urllib.parse.parse_qs(self.rfile.read(min(int(self.headers.get("Content-Length", 0)), body_cap)).decode(errors="ignore"))
    REQ.back = f"/{TOKEN}/actions"
    if parts[1] == "fx":
        if not args.actions:
            return self.send(404, "not found")
        mod = module("findings")
        info, err = (mod.post(parts[2], form, Ctx) if mod else ("", "Bugs module failed to load"))
        qs = urllib.parse.urlencode([(k, v) for k, v in (("info", info), ("err", err)) if v])
        loc = f"/{TOKEN}/findings" + (f"?{qs}" if qs else "")
        self.send_response(303); self.send_header("Location", loc); self.send_header("Content-Length", "0"); self.end_headers()
        return
    if parts[1] == "run":
        name = parts[2]
        if not args.actions or name not in ACTIONS:
            return self.send(404, "not found")
        text = form.get("text", [""])[0].strip()
        back = safe_back(form.get("back", [f"/{TOKEN}/actions"])[0])
        go = lambda loc: (self.send_response(303), self.send_header("Location", loc), self.send_header("Content-Length", "0"), self.end_headers())
        if name in NEEDS_TEXT and (not 6 <= len(text) <= 200 or any(ord(c) < 32 for c in text)):
            return go(with_param(back, "err", "short"))
        running = next((i for i, j in jobs.items() if j["name"] == name and j["proc"] and j["proc"].poll() is None), None)
        if running:   # already running: show that run instead of starting a second one
            return go(with_param(back, "job", running))
        if ACTIONS[name][3] and form.get("confirm") != ["yes"]:
            return self.send(200, confirm_page(name, text, back))
        if name in ("watch_start", "watch_stop"):
            return go(with_param(back, "job", start_internal(name, start_watchers if name == "watch_start" else stop_watchers)))
        return go(with_param(back, "job", start_job(name, text)))
    flows()
    if parts[2] in cache["by_id"]:
        with lock:
            tags = load_tags()
            cur = [] if "clear" in form else tags.get(parts[2], [])
            new = re.sub(r"[^\w .:+-]", "", form.get("tag", [""])[0])[:40].strip()  # plain label characters only
            if new and new not in cur:
                cur.append(new)
            tags[parts[2]] = cur
            tmpf = TAGS_FILE + ".tmp"
            json.dump(tags, open(tmpf, "w")); os.replace(tmpf, TAGS_FILE)  # atomic: a crash cannot leave half a file
    self.send_response(303); self.send_header("Location", f"/{TOKEN}/flow/{parts[2]}"); self.send_header("Content-Length", "0"); self.end_headers()


H.do_POST = do_POST
srv = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), H)  # loopback only: never reachable from the game network


def stop(*_):
    threading.Thread(target=srv.shutdown, daemon=True).start()


def idle_watch():
    while time.time() - last_hit < args.idle * 60:
        time.sleep(5)
    print(f"no request for {args.idle:.0f} min: closing", flush=True)
    stop()


signal.signal(signal.SIGTERM, stop)
threading.Thread(target=idle_watch, daemon=True).start()
print(f"traffic review: http://127.0.0.1:{args.port}/{TOKEN}/\n"
      f"  from your laptop first run:  ssh -L {args.port}:127.0.0.1:{args.port} root@<vulnbox>\n"
      f"  captures: {args.dir}   Ctrl-C closes the port (also closes itself after {args.idle:.0f} min idle)", flush=True)
try:
    srv.serve_forever()
except KeyboardInterrupt:
    pass
finally:
    srv.server_close()
    print("closed: port released", flush=True)
