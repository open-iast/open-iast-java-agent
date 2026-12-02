package com.github.java.sec.openiast.store;

import java.util.HashMap;
import java.util.Map;

/**
 * Structural de-duplication for {@link Cell}: a candidate whose {@link Cell.Key} matches an existing
 * cell returns that existing cell by reference. This is why the same data in many places costs one
 * object: {@code append(parent=P, offset=11)} issued a hundred times interns to a handful of cells
 * (one per distinct parent/offset), and every value points at them.
 */
public final class CellPool {

  private final Map<Cell.Key, Cell> pool = new HashMap<Cell.Key, Cell>();
  private int nextId;

  /** A fresh cell with a pool-assigned id (not interned). */
  Cell create(
      int length, boolean objectLevel, SourceSet sources, TagSet tags, TaintValue value,
      Op op, Cell a, Cell b,
      java.util.Map<String, Cell> fields, java.util.Map<String, Cell> elements) {
    return new Cell(nextId++, length, objectLevel, sources, tags, value, op, a, b, fields, elements);
  }

  /** The next free id; used when rebuilding a cell during a snapshot restore. */
  int nextId() {
    return nextId;
  }

  /**
   * Intern {@code candidate}: return the existing cell when its structure is identical, else store
   * the candidate and return it. Callers must treat the result as the canonical instance.
   */
  Cell intern(Cell candidate) {
    Cell.Key key =
        new Cell.Key(
            candidate.op, candidate.a, candidate.b, candidate.length,
            candidate.objectLevel, candidate.sources, candidate.tags,
            candidate.fields, candidate.elements);
    Cell existing = pool.get(key);
    if (existing != null) {
      return existing;
    }
    pool.put(key, candidate);
    return candidate;
  }

  public int size() {
    return pool.size();
  }

  public Cell get(int id) {
    // Pools are small per request; a linear scan keeps ids contiguous and avoids a second map.
    for (Cell cell : pool.values()) {
      if (cell.id == id) {
        return cell;
      }
    }
    return null;
  }

  public void clear() {
    pool.clear();
    nextId = 0;
  }
}
