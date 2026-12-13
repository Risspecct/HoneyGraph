package com.tkrcet.honeygraph.analytics;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

/**
 * Self-contained graph data science algorithms over an integer-indexed, weighted, undirected graph.
 * Kept free of Spring/domain types so they are easy to unit test.
 */
public final class GraphAlgorithms {

    private GraphAlgorithms() {
    }

    /** Weighted undirected graph in adjacency-list form. */
    public static final class WeightedGraph {
        final int n;
        final List<Map<Integer, Double>> adj;
        /** Self-loop weight per vertex (internal weight of aggregated Louvain communities). */
        final double[] loops;

        public WeightedGraph(int n) {
            this.n = n;
            this.loops = new double[n];
            this.adj = new ArrayList<>(n);
            for (int i = 0; i < n; i++) {
                adj.add(new HashMap<>());
            }
        }

        public void addEdge(int a, int b, double w) {
            if (a == b) {
                return;
            }
            adj.get(a).merge(b, w, Double::sum);
            adj.get(b).merge(a, w, Double::sum);
        }

        public int size() {
            return n;
        }

        public Map<Integer, Double> neighbours(int v) {
            return adj.get(v);
        }

        double strength(int v) {
            double s = 2 * loops[v];
            for (double w : adj.get(v).values()) {
                s += w;
            }
            return s;
        }
    }

    /** Weighted PageRank (power iteration, damping 0.85), normalised so the maximum score is 1. */
    public static double[] pageRank(WeightedGraph g, int iterations) {
        int n = g.n;
        double[] rank = new double[n];
        if (n == 0) {
            return rank;
        }
        double[] strength = new double[n];
        for (int v = 0; v < n; v++) {
            strength[v] = g.strength(v);
        }
        Arrays.fill(rank, 1.0 / n);
        double d = 0.85;
        for (int it = 0; it < iterations; it++) {
            double[] next = new double[n];
            double dangling = 0;
            for (int v = 0; v < n; v++) {
                if (strength[v] == 0) {
                    dangling += rank[v];
                }
            }
            double base = (1 - d) / n + d * dangling / n;
            Arrays.fill(next, base);
            for (int v = 0; v < n; v++) {
                if (strength[v] == 0) {
                    continue;
                }
                double share = d * rank[v] / strength[v];
                for (Map.Entry<Integer, Double> e : g.adj.get(v).entrySet()) {
                    next[e.getKey()] += share * e.getValue();
                }
            }
            rank = next;
        }
        double max = Arrays.stream(rank).max().orElse(1);
        for (int v = 0; v < n; v++) {
            rank[v] = max > 0 ? rank[v] / max : 0;
        }
        return rank;
    }

    /** Weakly connected components; returns a component id per vertex (isolated vertices get their own id). */
    public static int[] connectedComponents(WeightedGraph g) {
        int[] comp = new int[g.n];
        Arrays.fill(comp, -1);
        int next = 0;
        Deque<Integer> queue = new ArrayDeque<>();
        for (int s = 0; s < g.n; s++) {
            if (comp[s] != -1) {
                continue;
            }
            comp[s] = next;
            queue.add(s);
            while (!queue.isEmpty()) {
                int v = queue.poll();
                for (int u : g.adj.get(v).keySet()) {
                    if (comp[u] == -1) {
                        comp[u] = next;
                        queue.add(u);
                    }
                }
            }
            next++;
        }
        return comp;
    }

    /**
     * Louvain modularity optimisation (Blondel et al., 2008): repeated local moving of vertices
     * between communities followed by aggregation of communities into super-vertices.
     *
     * @return community id per vertex, ids are dense (0..k-1)
     */
    public static int[] louvain(WeightedGraph g, long seed) {
        int n = g.n;
        int[] membership = new int[n];
        for (int i = 0; i < n; i++) {
            membership[i] = i;
        }
        WeightedGraph current = g;
        Random random = new Random(seed);
        for (int level = 0; level < 10; level++) {
            int[] local = louvainLocalMoving(current, random);
            int communities = relabel(local);
            if (communities == current.n) {
                break; // no vertex moved: converged
            }
            for (int i = 0; i < n; i++) {
                membership[i] = local[membership[i]];
            }
            WeightedGraph aggregated = new WeightedGraph(communities);
            for (int v = 0; v < current.n; v++) {
                int cv = local[v];
                aggregated.loops[cv] += current.loops[v];
                for (Map.Entry<Integer, Double> e : current.adj.get(v).entrySet()) {
                    int cu = local[e.getKey()];
                    if (cv == cu) {
                        aggregated.loops[cv] += e.getValue() / 2; // each internal edge is visited from both ends
                    } else if (cv < cu) {
                        aggregated.addEdge(cv, cu, e.getValue());
                    }
                }
            }
            current = aggregated;
        }
        relabel(membership);
        return membership;
    }

    private static int[] louvainLocalMoving(WeightedGraph g, Random random) {
        int n = g.n;
        int[] community = new int[n];
        double[] k = new double[n];
        double[] totals = new double[n];
        double m2 = 0;
        for (int v = 0; v < n; v++) {
            community[v] = v;
            k[v] = g.strength(v);
            totals[v] = k[v];
            m2 += k[v];
        }
        if (m2 == 0) {
            return community;
        }
        List<Integer> order = new ArrayList<>(n);
        for (int i = 0; i < n; i++) {
            order.add(i);
        }
        boolean moved = true;
        int passes = 0;
        while (moved && passes++ < 20) {
            moved = false;
            Collections.shuffle(order, random);
            for (int v : order) {
                int own = community[v];
                Map<Integer, Double> linksTo = new HashMap<>();
                for (Map.Entry<Integer, Double> e : g.adj.get(v).entrySet()) {
                    linksTo.merge(community[e.getKey()], e.getValue(), Double::sum);
                }
                totals[own] -= k[v];
                int best = own;
                double bestGain = linksTo.getOrDefault(own, 0.0) - totals[own] * k[v] / m2;
                for (Map.Entry<Integer, Double> c : linksTo.entrySet()) {
                    double gain = c.getValue() - totals[c.getKey()] * k[v] / m2;
                    if (gain > bestGain + 1e-12) {
                        bestGain = gain;
                        best = c.getKey();
                    }
                }
                totals[best] += k[v];
                if (best != own) {
                    community[v] = best;
                    moved = true;
                }
            }
        }
        return community;
    }

    /** Re-numbers ids densely in place and returns the number of distinct ids. */
    private static int relabel(int[] ids) {
        Map<Integer, Integer> mapping = new HashMap<>();
        for (int i = 0; i < ids.length; i++) {
            ids[i] = mapping.computeIfAbsent(ids[i], x -> mapping.size());
        }
        return mapping.size();
    }

    /** Newman modularity Q of a partition, useful to report clustering quality. */
    public static double modularity(WeightedGraph g, int[] community) {
        double m2 = 0;
        Map<Integer, Double> totals = new HashMap<>();
        Map<Integer, Double> internal = new HashMap<>();
        for (int v = 0; v < g.n; v++) {
            double k = g.strength(v);
            m2 += k;
            totals.merge(community[v], k, Double::sum);
            internal.merge(community[v], 2 * g.loops[v], Double::sum);
            for (Map.Entry<Integer, Double> e : g.adj.get(v).entrySet()) {
                if (community[e.getKey()] == community[v]) {
                    internal.merge(community[v], e.getValue(), Double::sum);
                }
            }
        }
        if (m2 == 0) {
            return 0;
        }
        double q = 0;
        for (Map.Entry<Integer, Double> t : totals.entrySet()) {
            double in = internal.getOrDefault(t.getKey(), 0.0);
            q += in / m2 - Math.pow(t.getValue() / m2, 2);
        }
        return q;
    }
}
