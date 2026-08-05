#!/usr/bin/env python3
"""
recon_pipeline.py — one-click bug bounty / pentest recon flow for Kali.

Chains: subfinder -> dnsx -> httpx -> gau + katana -> gowitness -> nuclei
Enforces scope before anything gets scanned or saved.
Diffs against the previous run so you instantly see what's NEW.

amass intentionally excluded — too slow for iterative bug bounty runs.
subfinder alone covers most practical subdomain discovery needs.

gau = passive URL discovery (Wayback/Common Crawl/OTX archives)
katana = active JS-aware crawl (catches routes/forms archives never saw)
Both run — they cover different gaps, not the same one.

Requires (install on Kali):
    go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
    go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
    go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
    go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
    go install -v github.com/projectdiscovery/katana/cmd/katana@latest
    go install -v github.com/lc/gau/v2/cmd/gau@latest
    go install github.com/sensepost/gowitness@latest
    (ensure ~/go/bin is on PATH)

Usage:
    python3 recon_pipeline.py company.com --scope '.*\\.company\\.com$'
    python3 recon_pipeline.py company.com --scope '.*\\.company\\.com$' --skip-nuclei
"""

import argparse
import json
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


class ToolMissing(Exception):
    pass


class ReconPipeline:
    REQUIRED_TOOLS = ["subfinder", "dnsx", "httpx", "gau", "katana", "gowitness", "nuclei"]

    def __init__(self, domain: str, out_root: str = "recon_output",
                 scope_pattern: str | None = None, skip_nuclei: bool = False,
                 skip_screenshots: bool = False):
        self.domain = domain
        self.scope_re = re.compile(scope_pattern) if scope_pattern else None
        self.skip_nuclei = skip_nuclei
        self.skip_screenshots = skip_screenshots

        self.run_dir = Path(out_root) / domain
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.history_dir = self.run_dir / "history"
        self.history_dir.mkdir(exist_ok=True)

        self.log_path = self.run_dir / "pipeline.log"

    # ---------- infra ----------

    def log(self, msg: str):
        line = f"[{datetime.now().strftime('%H:%M:%S')}] {msg}"
        print(line)
        with open(self.log_path, "a") as f:
            f.write(line + "\n")

    def check_tools(self):
        missing = [t for t in self.REQUIRED_TOOLS if shutil.which(t) is None]
        if missing:
            raise ToolMissing(
                f"Missing tools: {', '.join(missing)}. "
                f"Install them and make sure they're on PATH (see script header)."
            )

    def run(self, cmd: list[str], outfile: str, stdin_data: str | None = None,
            timeout: int = 1800) -> Path:
        path = self.run_dir / outfile
        self.log(f"Running: {' '.join(cmd)}")
        try:
            result = subprocess.run(
                cmd,
                input=stdin_data,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            path.write_text(result.stdout)
            if result.returncode != 0 and result.stderr:
                self.log(f"  (stderr, non-fatal) {result.stderr.strip()[:300]}")
        except subprocess.TimeoutExpired:
            self.log(f"  TIMEOUT running {cmd[0]}, continuing with partial/empty output")
            path.touch()
        except FileNotFoundError:
            self.log(f"  {cmd[0]} not found, skipping this stage")
            path.touch()
        return path

    # ---------- scope enforcement ----------

    def in_scope(self, host_or_url: str) -> bool:
        if self.scope_re is None:
            return True  # no scope declared = no filtering (your call, but you'll get a warning)
        return bool(self.scope_re.search(host_or_url))

    def filter_scope(self, lines: list[str]) -> tuple[list[str], list[str]]:
        kept, dropped = [], []
        for line in lines:
            (kept if self.in_scope(line) else dropped).append(line)
        if dropped:
            self.log(f"  scope filter: kept {len(kept)}, dropped {len(dropped)} out-of-scope")
        return kept, dropped

    # ---------- stages ----------

    def subdomains(self) -> Path:
        self.log("=== Stage 1: Subdomain enumeration (subfinder) ===")
        sf = self.run(["subfinder", "-d", self.domain, "-silent"], "raw_subs_subfinder.txt")

        merged = set()
        if sf.exists():
            merged |= {l.strip() for l in sf.read_text().splitlines() if l.strip()}

        merged_list = sorted(merged)
        kept, dropped = self.filter_scope(merged_list)
        (self.run_dir / "subs_all.txt").write_text("\n".join(kept))
        if dropped:
            (self.run_dir / "subs_out_of_scope.txt").write_text("\n".join(dropped))
        self.log(f"  {len(kept)} in-scope subdomains found")
        return self.run_dir / "subs_all.txt"

    def resolve(self, subs_file: Path) -> Path:
        self.log("=== Stage 2: DNS resolution (filters dead/wildcard entries) ===")
        return self.run(["dnsx", "-l", str(subs_file), "-silent"], "resolved.txt")

    def probe_live(self, resolved_file: Path) -> Path:
        self.log("=== Stage 3: Live host probing (status, title, tech stack) ===")
        return self.run(
            ["httpx", "-l", str(resolved_file), "-silent", "-json",
             "-title", "-tech-detect", "-status-code", "-follow-redirects"],
            "live_hosts.json"
        )

    def discover_urls(self, live_file: Path) -> Path:
        self.log("=== Stage 4: URL/endpoint discovery (gau) ===")
        hosts = self._load_live_urls(live_file)
        if not hosts:
            return self.run_dir / "urls_gau.txt"
        stdin_data = "\n".join(h.replace("https://", "").replace("http://", "").split("/")[0]
                                for h in hosts)
        out = self.run(["gau", "--subs", "--providers", "wayback,otx,urlscan"],
                        "urls_gau_raw.txt", stdin_data=stdin_data, timeout=300)
        raw_lines = out.read_text().splitlines() if out.exists() else []
        kept, _ = self.filter_scope(raw_lines)
        (self.run_dir / "urls_gau.txt").write_text("\n".join(sorted(set(kept))))
        return self.run_dir / "urls_gau.txt"

    def crawl_active(self, live_file: Path) -> Path:
        self.log("=== Stage 4b: Active JS-aware crawl (katana) ===")
        hosts = self._load_live_urls(live_file)
        if not hosts or not shutil.which("katana"):
            self.log("  no live hosts or katana not installed, skipping")
            (self.run_dir / "urls_katana.txt").touch()
            return self.run_dir / "urls_katana.txt"

        hosts_file = self.run_dir / "hosts_for_katana.txt"
        hosts_file.write_text("\n".join(hosts))
        out = self.run(
            ["katana", "-list", str(hosts_file), "-silent", "-jc", "-kf", "all",
             "-d", "3", "-c", "10"],
            "urls_katana_raw.txt",
            timeout=600
        )
        raw_lines = out.read_text().splitlines() if out.exists() else []
        kept, _ = self.filter_scope(raw_lines)
        (self.run_dir / "urls_katana.txt").write_text("\n".join(sorted(set(kept))))
        return self.run_dir / "urls_katana.txt"

    def merge_urls(self, gau_file: Path, katana_file: Path) -> Path:
        merged = set()
        for p in [gau_file, katana_file]:
            if p.exists():
                merged |= {l.strip() for l in p.read_text().splitlines() if l.strip()}
        out = self.run_dir / "urls_all.txt"
        out.write_text("\n".join(sorted(merged)))
        self.log(f"  merged endpoint list: {len(merged)} unique URLs (gau + katana)")
        return out

    def screenshot(self, live_file: Path):
        if self.skip_screenshots:
            return
        self.log("=== Stage 5: Screenshotting live hosts ===")
        if not shutil.which("gowitness"):
            self.log("  gowitness not installed, skipping")
            return
        shots_dir = self.run_dir / "screenshots"
        shots_dir.mkdir(exist_ok=True)
        urls_file = self.run_dir / "live_urls_for_shots.txt"
        urls_file.write_text("\n".join(self._load_live_urls(live_file)))
        self.run(
            ["gowitness", "file", "-f", str(urls_file), "-P", str(shots_dir), "--no-http"],
            "screenshot_log.txt"
        )

    def vuln_scan(self, live_file: Path):
        if self.skip_nuclei:
            self.log("=== Stage 6: nuclei skipped (--skip-nuclei) ===")
            return
        self.log("=== Stage 6: Light vuln/exposure scan (nuclei, non-intrusive templates) ===")
        urls = self._load_live_urls(live_file)
        nuclei_input = self.run_dir / "nuclei_input.txt"
        nuclei_input.write_text("\n".join(urls))
        self.run(
            ["nuclei", "-l", str(nuclei_input), "-t", "exposures,misconfiguration",
             "-silent", "-jsonl", "-rate-limit", "50"],
            "nuclei_results.jsonl"
        )

    def _load_live_urls(self, live_file: Path) -> list[str]:
        if not live_file.exists():
            return []
        urls = []
        for line in live_file.read_text().splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                urls.append(json.loads(line)["url"])
            except (json.JSONDecodeError, KeyError):
                continue
        return urls

    # ---------- diffing ----------

    def snapshot_and_diff(self):
        self.log("=== Diffing against previous run ===")
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        current_subs = set((self.run_dir / "subs_all.txt").read_text().splitlines()) \
            if (self.run_dir / "subs_all.txt").exists() else set()
        current_urls = set((self.run_dir / "urls_all.txt").read_text().splitlines()) \
            if (self.run_dir / "urls_all.txt").exists() else set()

        prev_subs_file = self.history_dir / "latest_subs.txt"
        prev_urls_file = self.history_dir / "latest_urls.txt"

        new_subs = current_subs - set(prev_subs_file.read_text().splitlines()) \
            if prev_subs_file.exists() else current_subs
        new_urls = current_urls - set(prev_urls_file.read_text().splitlines()) \
            if prev_urls_file.exists() else current_urls

        if prev_subs_file.exists() or prev_urls_file.exists():
            diff_report = self.history_dir / f"diff_{timestamp}.txt"
            diff_report.write_text(
                f"NEW SUBDOMAINS ({len(new_subs)}):\n" + "\n".join(sorted(new_subs)) +
                f"\n\nNEW URLS ({len(new_urls)}):\n" + "\n".join(sorted(new_urls))
            )
            self.log(f"  {len(new_subs)} new subdomains, {len(new_urls)} new URLs since last run")
            self.log(f"  diff saved to {diff_report}")
        else:
            self.log("  first run for this target, nothing to diff against yet")

        prev_subs_file.write_text("\n".join(sorted(current_subs)))
        prev_urls_file.write_text("\n".join(sorted(current_urls)))

    # ---------- orchestration ----------

    def full_recon(self):
        self.check_tools()
        if self.scope_re is None:
            self.log("WARNING: no --scope provided, nothing will be filtered. "
                      "Strongly recommended to pass one for bug bounty work.")

        subs = self.subdomains()
        resolved = self.resolve(subs)
        live = self.probe_live(resolved)
        gau_urls = self.discover_urls(live)
        katana_urls = self.crawl_active(live)
        self.merge_urls(gau_urls, katana_urls)
        self.screenshot(live)
        self.vuln_scan(live)
        self.snapshot_and_diff()

        self.log(f"=== Done. Output in {self.run_dir} ===")
        return self.run_dir


def main():
    parser = argparse.ArgumentParser(description="One-click recon pipeline")
    parser.add_argument("domain", help="target domain, e.g. company.com")
    parser.add_argument("--scope", help=r"regex to enforce scope, e.g. '.*\.company\.com$'")
    parser.add_argument("--out", default="recon_output", help="output root directory")
    parser.add_argument("--skip-nuclei", action="store_true")
    parser.add_argument("--skip-screenshots", action="store_true")
    args = parser.parse_args()

    pipeline = ReconPipeline(
        args.domain,
        out_root=args.out,
        scope_pattern=args.scope,
        skip_nuclei=args.skip_nuclei,
        skip_screenshots=args.skip_screenshots,
    )
    try:
        pipeline.full_recon()
    except ToolMissing as e:
        print(f"\nERROR: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
