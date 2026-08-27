"""
NetMonitor Network Graph PageRank & Betweenness Centrality Analytics
"""

from typing import Dict, List, Set


class NetworkCentralityAnalyzer:
    @staticmethod
    def calculate_degree_centrality(adjacency_list: Dict[str, Set[str]]) -> Dict[str, float]:
        n = len(adjacency_list)
        if n <= 1:
            return {node: 0.0 for node in adjacency_list}
        return {node: len(neighbors) / (n - 1) for node, neighbors in adjacency_list.items()}

    @staticmethod
    def calculate_pagerank(
        adjacency_list: Dict[str, Set[str]],
        damping: float = 0.85,
        max_iter: int = 50,
        tol: float = 1e-4,
    ) -> Dict[str, float]:
        nodes = list(adjacency_list.keys())
        n = len(nodes)
        if n == 0:
            return {}

        ranks = {node: 1.0 / n for node in nodes}
        for _ in range(max_iter):
            new_ranks: Dict[str, float] = {}
            diff = 0.0
            for node in nodes:
                incoming_sum = sum(
                    ranks[src] / len(adjacency_list[src])
                    for src in nodes
                    if node in adjacency_list[src] and len(adjacency_list[src]) > 0
                )
                new_rank = (1.0 - damping) / n + damping * incoming_sum
                diff += abs(new_rank - ranks[node])
                new_ranks[node] = new_rank
            ranks = new_ranks
            if diff < tol:
                break
        return ranks
