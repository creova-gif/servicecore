from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime
from urllib.parse import urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup
from pydantic import BaseModel, Field

from servicecore.scanners import (
    PdfUaInspector,
    ScannerBackend,
    WebAxeScanner,
    _safe_http_get,
    discover_pdf_links,
    validate_public_url,
)
from servicecore.schemas import (
    AuditBundle,
    CrawlGraph,
    FindingEvidence,
    GraphEdge,
    GraphEdgeKind,
    GraphNode,
    ScannerError,
    SSRFBlockedError,
)

__all__ = [
    "CrawlConfig",
    "SiteCrawlScanner",
    "extract_crawl_graph",
]

_ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})


def _default_html_fetcher(url: str) -> str:
    """Fetch public HTML via SSRF-safe HTTP GET and decode as UTF-8."""
    data, _, _ = _safe_http_get(url)
    return data.decode("utf-8", errors="replace")


def _canonicalize_url(url: str) -> str:
    """Strip URL fragments and normalize empty root paths to '/'."""
    parts = urlsplit(url.strip())
    path = parts.path or "/"
    return urlunsplit((parts.scheme, parts.netloc, path, parts.query, ""))


class CrawlConfig(BaseModel):
    """Bounded configuration for multi-page site and PDF crawling."""

    max_pages: int = Field(default=5, ge=1, le=20)
    max_pdfs: int = Field(default=5, ge=0, le=20)
    max_html_bytes: int = Field(default=2_000_000, ge=10_000)
    crawl_budget_seconds: float = Field(default=60.0, gt=0.0)


class SiteCrawlScanner:
    """Same-origin BFS site & PDF crawler implementing ScannerBackend."""

    def __init__(
        self,
        web_scanner: ScannerBackend | None = None,
        pdf_scanner: ScannerBackend | None = None,
        html_fetcher: Callable[[str], str] | None = None,
        config: CrawlConfig | None = None,
    ) -> None:
        self.web_scanner: ScannerBackend = web_scanner or WebAxeScanner()
        self.pdf_scanner: ScannerBackend = pdf_scanner or PdfUaInspector()
        self.html_fetcher: Callable[[str], str] = html_fetcher or _default_html_fetcher
        self.config: CrawlConfig = config or CrawlConfig()
        self.affected_pages: dict[tuple[str, str], int] = {}
        self.crawled_pages: list[str] = []
        self.discovered_pdfs: list[str] = []
        self.last_graph: CrawlGraph | None = None

    def _extract_same_origin_links(
        self,
        html: str,
        base_url: str,
        root_netloc: str,
    ) -> list[str]:
        """Extract SSRF-validated, same-origin, non-PDF HTML links from anchor tags."""
        soup = BeautifulSoup(html, "html.parser")
        links: list[str] = []
        for anchor in soup.find_all("a", href=True):
            raw_href = str(anchor["href"]).strip()
            if not raw_href or raw_href.startswith("#"):
                continue

            resolved = _canonicalize_url(urljoin(base_url, raw_href))
            parsed = urlsplit(resolved)
            if parsed.scheme.lower() not in _ALLOWED_SCHEMES:
                continue
            if parsed.netloc.lower() != root_netloc:
                continue
            if parsed.path.lower().endswith(".pdf"):
                continue

            try:
                validated = validate_public_url(resolved)
            except (SSRFBlockedError, ScannerError):
                continue

            links.append(validated)
        return links

    def _collect_pdf_links(
        self,
        html: str,
        base_url: str,
        seen_pdfs: set[str],
        discovered_pdfs: list[str],
    ) -> list[str]:
        """Discover, SSRF-validate, and record unique PDF links up to max_pdfs.

        Returns the PDF URLs newly added by this call (for graph edge recording).
        """
        remaining = self.config.max_pdfs - len(discovered_pdfs)
        if remaining <= 0:
            return []

        added: list[str] = []
        candidates = discover_pdf_links(html, base_url, max_links=self.config.max_pdfs)
        for pdf_url in candidates:
            if len(discovered_pdfs) >= self.config.max_pdfs:
                break
            try:
                validated = validate_public_url(pdf_url)
            except (SSRFBlockedError, ScannerError):
                continue
            if validated in seen_pdfs:
                continue
            seen_pdfs.add(validated)
            discovered_pdfs.append(validated)
            added.append(validated)
        return added

    def scan(self, target: str) -> list[FindingEvidence]:
        """Crawl up to max_pages same-origin HTML pages and max_pdfs PDFs."""
        validated_root = validate_public_url(target)
        root_url = _canonicalize_url(validated_root)
        root_netloc = urlsplit(root_url).netloc.lower()

        queue: deque[str] = deque([root_url])
        visited_pages: set[str] = {root_url}
        crawled_pages: list[str] = []
        discovered_pdfs: list[str] = []
        seen_pdfs: set[str] = set()

        html_findings_by_key: dict[tuple[str, str], FindingEvidence] = {}
        pages_per_key: dict[tuple[str, str], set[str]] = {}
        edge_keys: set[tuple[str, str, str]] = set()
        graph_edges: list[GraphEdge] = []

        def _record_edge(source: str, target: str, kind: GraphEdgeKind) -> None:
            key = (source, target, kind)
            if key in edge_keys:
                return
            edge_keys.add(key)
            graph_edges.append(
                GraphEdge(
                    source_url=source,
                    target_url=target,
                    kind=kind,
                )
            )

        deadline = time.monotonic() + self.config.crawl_budget_seconds
        while queue and len(crawled_pages) < self.config.max_pages:
            if time.monotonic() >= deadline:
                break
            current_url = queue.popleft()
            is_root = current_url == root_url

            try:
                current_url = _canonicalize_url(validate_public_url(current_url))
                html = self.html_fetcher(current_url)
                page_findings = self.web_scanner.scan(current_url)
            except SSRFBlockedError:
                if is_root:
                    raise
                continue
            except ScannerError:
                if is_root:
                    raise
                continue

            crawled_pages.append(current_url)

            for finding in page_findings:
                key = (finding.rule_id, finding.component_fingerprint)
                pages_per_key.setdefault(key, set()).add(current_url)
                if key not in html_findings_by_key:
                    html_findings_by_key[key] = finding

            if len(html.encode("utf-8", errors="replace")) <= self.config.max_html_bytes:
                for pdf_link in self._collect_pdf_links(
                    html, current_url, seen_pdfs, discovered_pdfs
                ):
                    _record_edge(current_url, pdf_link, "pdf_link")

                for link in self._extract_same_origin_links(html, current_url, root_netloc):
                    _record_edge(current_url, link, "html_link")
                    if link not in visited_pages:
                        visited_pages.add(link)
                        queue.append(link)

        pdf_findings: list[FindingEvidence] = []
        for pdf_url in discovered_pdfs:
            try:
                validated_pdf = validate_public_url(pdf_url)
                pdf_findings.extend(self.pdf_scanner.scan(validated_pdf))
            except (SSRFBlockedError, ScannerError):
                continue

        self.crawled_pages = crawled_pages
        self.discovered_pdfs = discovered_pdfs
        self.affected_pages = {key: len(urls) for key, urls in pages_per_key.items()}

        crawled_set = set(crawled_pages)
        nodes: list[GraphNode] = [
            GraphNode(url=url, kind="html_page", scanned=url in crawled_set)
            for url in sorted(visited_pages)
        ]
        nodes.extend(
            GraphNode(url=pdf_url, kind="pdf", scanned=True)
            for pdf_url in discovered_pdfs
        )
        self.last_graph = CrawlGraph(
            audit_id="unassigned",
            org_id="unassigned",
            root_url=root_url,
            nodes=nodes,
            edges=graph_edges,
            crawled_at_utc=datetime.now(UTC),
        )

        aggregated_html_findings: list[FindingEvidence] = []
        for key, finding in html_findings_by_key.items():
            count = self.affected_pages[key]
            if count > 1:
                updated_desc = f"{finding.description} [affected_pages={count}]".strip()
                aggregated_html_findings.append(
                    finding.model_copy(update={"description": updated_desc})
                )
            else:
                aggregated_html_findings.append(finding)

        return aggregated_html_findings + pdf_findings


def extract_crawl_graph(scanner: object, bundle: AuditBundle) -> CrawlGraph:
    """Return the scanner's recorded crawl graph rebound to ``bundle``.

    ``SiteCrawlScanner`` populates ``last_graph`` during ``scan``; other
    scanner backends yield a single-node graph rooted at the audit target so
    ``GET /audits/{id}/graph`` works uniformly (ADR-004).
    """
    graph = getattr(scanner, "last_graph", None)
    if isinstance(graph, CrawlGraph):
        return graph.model_copy(
            update={"audit_id": bundle.audit_id, "org_id": bundle.org_id}
        )
    return CrawlGraph(
        audit_id=bundle.audit_id,
        org_id=bundle.org_id,
        root_url=bundle.target_url,
        nodes=[GraphNode(url=bundle.target_url, kind="html_page", scanned=True)],
        edges=[],
    )
