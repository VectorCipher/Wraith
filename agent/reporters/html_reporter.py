"""
WRAITH HTML Reporter.

Fetches data from the SQLite database and generates a professional
HTML penetration test report using Jinja2 templates.
"""

import re
from tempfile import NamedTemporaryFile
from urllib.parse import urlsplit
from pathlib import Path
from jinja2 import Environment, FileSystemLoader

from databases.db import DatabaseManager
from utils.logger import get_logger
from utils.redaction import redact

logger = get_logger("reporters.html")

class HtmlReporter:
    """Generates HTML reports from scan data."""

    def __init__(self, db_manager: DatabaseManager, reports_dir: Path | None = None):
        self.db = db_manager
        
        # Setup Jinja2 environment
        template_dir = Path(__file__).parent / "templates"
        self.env = Environment(loader=FileSystemLoader(str(template_dir)), autoescape=True,
                               finalize=lambda value: redact(value) if isinstance(value, str) else value)
        
        # Ensure reports directory exists
        if reports_dir is None:
            self.reports_dir = Path.home() / ".wraith" / "reports"
        else:
            path = Path(reports_dir)
            if path.parts and path.parts[0] == "~":
                path = Path.home().joinpath(*path.parts[1:])
            self.reports_dir = path
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def generate_report(self, scan_id: str) -> str:
        """
        Generate an HTML report for the given scan_id.
        Returns the absolute path to the generated HTML file.
        """
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", scan_id):
            raise ValueError("Invalid scan ID")
        if redact(scan_id) != scan_id:
            raise ValueError("Unsafe scan ID")
        scan = self.db.get_scan(scan_id)
        if not scan:
            raise ValueError(f"Scan ID {scan_id} not found in database.")

        endpoints = self.db.get_endpoints(scan_id)
        vulns = self.db.get_vulnerabilities(scan_id)

        # Prepare template context
        context = {
            "scan_id": scan_id,
            "target_url": urlsplit(scan["target_url"]).hostname or "[hidden]",
            "start_time": scan["start_time"],
            "end_time": scan["end_time"],
            "status": scan["status"],
            "endpoints": endpoints,
            "vulnerabilities": vulns,
            "critical_count": sum(1 for v in vulns if v.severity.value == "critical"),
            "high_count": sum(1 for v in vulns if v.severity.value == "high"),
            "medium_count": sum(1 for v in vulns if v.severity.value == "medium"),
            "low_count": sum(1 for v in vulns if v.severity.value == "low"),
            "info_count": sum(1 for v in vulns if v.severity.value == "info"),
        }

        # Render template
        template = self.env.get_template("report.html")
        html_content = template.render(**context)

        # Save to file
        report_path = self.reports_dir / f"wraith_report_{scan_id}.html"
        # Publish only after the entire file is written and closed, including on Windows.
        temporary = None
        try:
            with NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=self.reports_dir, delete=False
            ) as stream:
                temporary = Path(stream.name)
                stream.write(html_content)
            temporary.replace(report_path)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

        logger.info(f"Generated HTML report at {report_path}")
        return str(report_path)
