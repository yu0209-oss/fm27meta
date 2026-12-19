"""common.py - shared command line options and the work-folder file names of the port tools.

Every tool takes --old-dll (the build the site table was written for: Game Pass 27.2.1), --new-dll (the build to port to: your Steam build) and --work
(a folder for intermediate files; it can get large, keep it off the system drive). Nothing is read from fixed paths.
"""
import argparse, os, sys
from pathlib import Path


def add_common(ap, need_new=True, need_sites=False):
    ap.add_argument('--old-dll', required=True, help='game_plugin.dll the Sites table was written for (Game Pass 27.2.1, sha256 5a94c363...)')
    if need_new: ap.add_argument('--new-dll', required=True, help='game_plugin.dll to port to (your Steam build)')
    ap.add_argument('--work', required=True, help='folder for intermediate files (s1_old.pkl, s1_new.pkl, s2_match.pkl, s3_diff.pkl, sites_map_raw.json, ...)')
    if need_sites: ap.add_argument('--sites', required=True, help='patch spec json (data/patch_plugin_r5d.json: sites, code_arrays, set_addrs, ...)')
    ap.add_argument('--shift-delta', type=lambda x: int(x, 0), default=0,
                    help='player-struct displacement shift found by s3_census.py (27.2 -> 27.2.1 was 0x20: old disp - 0x20). 0 = no shift assumed')
    ap.add_argument('--shift-lo', type=lambda x: int(x, 0), default=0xE28, help='lowest old displacement of the shifted band')
    ap.add_argument('--shift-hi', type=lambda x: int(x, 0), default=0x2400, help='end of the shifted band')
    return ap


def work_files(work):
    w = Path(work); w.mkdir(parents=True, exist_ok=True)
    return dict(s1_old=w / 's1_old.pkl', s1_new=w / 's1_new.pkl', s2=w / 's2_match.pkl', s3=w / 's3_diff.pkl', census=w / 's3_census.pkl',
                sitemap=w / 'sites_map_raw.json', out=w / 'out')


def parse(ap, **kw):
    add_common(ap, **kw)
    a = ap.parse_args()
    a.files = work_files(a.work)
    return a
