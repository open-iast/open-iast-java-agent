package com.github.java.sec.openiast.common;

import com.github.java.sec.openiast.common.Finding;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;

/**
 * The findings recorded in this process, held in memory for the exporters and the demo.
 *
 * <p>The base itself keeps only a bounded event history; the product keeps its own graded findings
 * so an exporter can drain them and a test can assert on them. It de-duplicates by
 * {@link Finding#dedupeKey()} within one trace, because a value that reaches the same sink twice in
 * one request is one vulnerability, not two.
 */
public final class FindingStore {

  private static final int MAX = 5000;

  private final Deque<Finding> findings = new ArrayDeque<Finding>();
  private final java.util.Set<String> seenKeys = new java.util.HashSet<String>();
  private long recorded;
  private long duplicates;

  /** Record a finding; returns whether it was new (not a duplicate in this trace). */
  public synchronized boolean record(Finding finding) {
    if (finding == null) {
      return false;
    }
    if (!seenKeys.add(finding.dedupeKey())) {
      duplicates++;
      return false;
    }
    findings.addLast(finding);
    recorded++;
    while (findings.size() > MAX) {
      Finding evicted = findings.removeFirst();
      seenKeys.remove(evicted.dedupeKey());
    }
    return true;
  }

  /** A copy of every finding held now, oldest first. */
  public synchronized List<Finding> list() {
    return new ArrayList<Finding>(findings);
  }

  /** Drain every finding and clear the de-duplication set. */
  public synchronized List<Finding> drain() {
    List<Finding> drained = new ArrayList<Finding>(findings);
    findings.clear();
    seenKeys.clear();
    return drained;
  }

  public synchronized long recorded() {
    return recorded;
  }

  public synchronized long duplicates() {
    return duplicates;
  }

  public synchronized int size() {
    return findings.size();
  }
}
