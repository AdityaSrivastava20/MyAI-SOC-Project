"""Graph connected-components clustering for alert correlation."""

from __future__ import annotations

from typing import Any

from ai.alert_correlation.similarity import compute_alert_similarity


def build_alert_clusters(
    alerts: list[dict[str, Any]],
    similarity_threshold: float = 0.45,
    window_minutes: int = 120,
) -> list[dict[str, Any]]:
    """Group alerts into connected components using entity/temporal similarity edges."""
    n = len(alerts)
    if n == 0:
        return []

    adj: list[list[int]] = [[] for _ in range(n)]
    edges: list[dict[str, Any]] = []

    for i in range(n):
        for j in range(i + 1, n):
            sim, reasons = compute_alert_similarity(alerts[i], alerts[j], window_minutes=window_minutes)
            if sim >= similarity_threshold:
                adj[i].append(j)
                adj[j].append(i)
                edges.append({
                    "source": alerts[i].get("id", i),
                    "target": alerts[j].get("id", j),
                    "similarity": sim,
                    "reasons": reasons,
                })

    visited = [False] * n
    clusters: list[dict[str, Any]] = []

    for start in range(n):
        if visited[start]:
            continue
        stack = [start]
        visited[start] = True
        component_indices: list[int] = []
        while stack:
            cur = stack.pop()
            component_indices.append(cur)
            for nxt in adj[cur]:
                if not visited[nxt]:
                    visited[nxt] = True
                    stack.append(nxt)

        member_alerts = [alerts[idx] for idx in sorted(component_indices)]
        member_ids = {a.get("id", idx) for idx, a in zip(sorted(component_indices), member_alerts)}
        cluster_edges = [e for e in edges if e["source"] in member_ids and e["target"] in member_ids]
        clusters.append({
            "alerts": member_alerts,
            "edges": cluster_edges,
        })

    return clusters
