package com.tkrcet.honeygraph;

import com.tkrcet.honeygraph.analytics.GraphAlgorithms;
import com.tkrcet.honeygraph.analytics.GraphAlgorithms.WeightedGraph;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class GraphAlgorithmsTest {

    /** Two 4-cliques joined by a single weak bridge. */
    private static WeightedGraph twoCliques() {
        WeightedGraph g = new WeightedGraph(8);
        for (int base : new int[]{0, 4}) {
            for (int a = base; a < base + 4; a++) {
                for (int b = a + 1; b < base + 4; b++) {
                    g.addEdge(a, b, 1);
                }
            }
        }
        g.addEdge(3, 4, 0.1);
        return g;
    }

    @Test
    void louvainSeparatesDenseClusters() {
        WeightedGraph g = twoCliques();
        int[] c = GraphAlgorithms.louvain(g, 1);
        assertThat(c[0]).isEqualTo(c[1]).isEqualTo(c[2]).isEqualTo(c[3]);
        assertThat(c[4]).isEqualTo(c[5]).isEqualTo(c[6]).isEqualTo(c[7]);
        assertThat(c[0]).isNotEqualTo(c[4]);
        assertThat(GraphAlgorithms.modularity(g, c)).isGreaterThan(0.4);
    }

    @Test
    void pageRankFavoursHubs() {
        WeightedGraph g = new WeightedGraph(5);
        for (int i = 1; i < 5; i++) {
            g.addEdge(0, i, 1);
        }
        double[] pr = GraphAlgorithms.pageRank(g, 30);
        assertThat(pr[0]).isEqualTo(1.0);
        assertThat(pr[1]).isLessThan(pr[0]);
    }

    @Test
    void connectedComponentsFindsIslands() {
        WeightedGraph g = new WeightedGraph(5);
        g.addEdge(0, 1, 1);
        g.addEdge(1, 2, 1);
        g.addEdge(3, 4, 1);
        int[] c = GraphAlgorithms.connectedComponents(g);
        assertThat(c[0]).isEqualTo(c[2]);
        assertThat(c[3]).isEqualTo(c[4]).isNotEqualTo(c[0]);
    }
}
