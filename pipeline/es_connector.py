"""
Elasticsearch connection helper with retry logic and health checks.
"""

from __future__ import annotations

import logging
import time
from typing import Optional, Dict, List, Any

log = logging.getLogger(__name__)


class ESConnector:
    """Thread-safe Elasticsearch client wrapper."""

    def __init__(
        self,
        host: str = "localhost",
        port: int = 9200,
        username: str = "",
        password: str = "",
        timeout: int = 5,
        max_retries: int = 3,
    ):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.max_retries = max_retries
        self._client = None
        self._connected = False
        self._connect(username, password)

    def _connect(self, username: str, password: str):
        try:
            from elasticsearch import Elasticsearch, NotFoundError

            kwargs: Dict[str, Any] = {
                "hosts": [f"http://{self.host}:{self.port}"],
                "request_timeout": self.timeout,
                "retry_on_timeout": True,
                "max_retries": self.max_retries,
            }
            if username and password:
                kwargs["basic_auth"] = (username, password)

            self._client = Elasticsearch(**kwargs)
            info = self._client.info()
            self._connected = True
            log.info(f"Elasticsearch connected: {self.host}:{self.port} "
                     f"(version {info['version']['number']})")
        except Exception as e:
            log.warning(f"Elasticsearch unavailable: {e}")
            self._connected = False

    @property
    def is_connected(self) -> bool:
        if not self._connected or self._client is None:
            return False
        try:
            self._client.ping()
            return True
        except Exception:
            self._connected = False
            return False

    def search(
        self,
        index: str,
        query: Dict,
        size: int = 100,
        sort: Optional[List] = None,
    ) -> List[Dict]:
        """Execute a search query. Returns list of _source dicts."""
        if not self.is_connected:
            return []
        try:
            body: Dict[str, Any] = {"query": query, "size": size}
            if sort:
                body["sort"] = sort
            resp = self._client.search(index=index, body=body)
            return [hit["_source"] for hit in resp["hits"]["hits"]]
        except Exception as e:
            log.error(f"ES search failed: {e}")
            return []

    def index_document(self, index: str, document: Dict, doc_id: Optional[str] = None) -> bool:
        if not self.is_connected:
            return False
        try:
            self._client.index(index=index, id=doc_id, body=document)
            return True
        except Exception as e:
            log.error(f"ES index failed: {e}")
            return False

    def get_recent_events(
        self,
        index_pattern: str = "quantum-edr-events-*",
        since_minutes: int = 5,
        max_events: int = 100,
    ) -> List[Dict]:
        """Fetch events from the last N minutes, newest first."""
        query = {
            "bool": {
                "must": [{"range": {"@timestamp": {"gte": f"now-{since_minutes}m"}}}]
            }
        }
        return self.search(
            index=index_pattern,
            query=query,
            size=max_events,
            sort=[{"@timestamp": {"order": "desc"}}],
        )

    def get_unscored_events(
        self,
        index_pattern: str = "quantum-edr-events-*",
        max_events: int = 100,
    ) -> List[Dict]:
        """Fetch events that haven't been scored by the ML engine yet."""
        query = {
            "bool": {
                "must_not": [{"exists": {"field": "edr_score"}}],
                "filter": [{"range": {"@timestamp": {"gte": "now-10m"}}}],
            }
        }
        return self.search(index=index_pattern, query=query, size=max_events)

    def update_event_score(
        self,
        index: str,
        doc_id: str,
        score: float,
        severity: str,
        rf_score: float,
        qsvm_score: float,
    ) -> bool:
        """Write ML score back to the Elasticsearch document."""
        if not self.is_connected:
            return False
        try:
            self._client.update(
                index=index,
                id=doc_id,
                body={
                    "doc": {
                        "edr_score": score,
                        "edr_severity": severity,
                        "edr_rf_score": rf_score,
                        "edr_qsvm_score": qsvm_score,
                        "edr_scored_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    }
                },
            )
            return True
        except Exception as e:
            log.error(f"ES update failed: {e}")
            return False
