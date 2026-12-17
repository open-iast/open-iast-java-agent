package com.github.java.sec.openiast.store;

import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The engine's storage heap: values are pointers to {@link Cell}s, propagation adds one
 * structurally de-duplicated cell, and slices are reconstructed only when asked.
 *
 * <p>Scopes are per thread (matching the base's request-scope model). Within one scope — one
 * request — every value, source and deformation lives in one small pool; a value seen in ten
 * places is one cell referenced ten times, not ten copies. This is the JVM heap's sharing applied
 * to taint, and it is what decouples the engine's cost from how often data was propagated.
 */
public final class Store {

  private static final int DEFAULT_MAX_DEPTH = 4096;
  private static final int EXPAND_CACHE = 4096;

  /**
   * The most values one scope may track before it stops taking new ones.
   *
   * <p>Bound is the whole point of the store: without it a long request that touches millions of
   * distinct strings (a batch job reading a file under the agent) grows one shape per value and
   * OOMs the application. Measured on a flat workload: ~117 bytes per tracked value, so a million
   * is ~110 MB inside one request — too much for a component that runs in the application's
   * process. This cap is ~31 MB — more than ten times the largest request measured here (20,000
   * distinct values in one test), and low enough that the store is never the memory headline.
   * A mark is an optimisation for the finding pipeline, never a reason to fail the request: once
   * the cap is reached the store stops taking NEW values (one already known keeps updating its
   * shape) and
   * reports the overflow once so an operator can see it. Values already flowing still hit their
   * sinks through the base engine, whose own shadow is bounded separately; only the store's extra
   * structure is ceded, not detection.
   */
  public static final int DEFAULT_MAX_TRACKED_VALUES = 1 << 18;

  private static final ThreadLocal<Scope> CURRENT = new ThreadLocal<Scope>();

  private Store() {
  }

  // ---- scope lifecycle ----

  public static void openScope() {
    CURRENT.set(new Scope());
  }

  public static void closeScope() {
    Scope scope = CURRENT.get();
    if (scope != null) {
      // Release every reference the scope held so the whole cell graph is collectable at once,
      // rather than waiting for the ThreadLocal entry to be replaced. Ids/tables are cleared too,
      // because a reused pooled thread must not see a prior request's shapes.
      scope.pool.clear();
      scope.values.clear();
      scope.marks.clear();
      scope.cellValues.clear();
      scope.cache.clear();
      scope.stats.clear();
      // The leak probe keeps one weak handle per cell this request ever interned; without this
      // clear a pooled worker's next request pays a scan over all of them (diagnostics only, but
      // measured: 262k stale handles after one 262k-value request).
      scope.probe.clear();
    }
    CURRENT.remove();
  }

  public static boolean hasScope() {
    return CURRENT.get() != null;
  }

  // ---- tagging ----

  /** Mark {@code value} with the source {@code label}; returns its cell. */
  public static Cell tag(Object value, String label) {
    if (value == null || label == null) {
      return null;
    }
    Scope scope = requireScope();
    return internValue(
        scope,
        value,
        new Cell.Builder(scope)
            .lengthOf(value)
            .source(SourceSet.of(scope.sources.intern(label))));
  }

  /** Union another cell's sources into {@code value}; returns its merged cell. */
  public static Cell union(Object value, Cell other) {
    if (value == null || other == null) {
      return null;
    }
    Scope scope = requireScope();
    Cell current = scope.marks.get(value);
    SourceSet merged =
        current == null ? other.sources : current.sources.union(other.sources);
    if (current != null && merged == current.sources) {
      scope.stats.unionNoops++;
      return current;
    }
    Cell.Builder builder =
        new Cell.Builder(scope)
            .lengthOf(value)
            .source(merged)
            .op(Op.keep())
            .child(current);
    return internValue(scope, value, builder);
  }

  // ---- deformations ----
  //
  // Every deformation takes the derived RESULT value plus the inputs it came from, and attaches a
  // new cell to the result. The result cell references the input cells, so expansion replays the
  // chain; nothing is copied. `other` is the second input cell when the op needs it (append/insert/
  // replace/format/overwrite), otherwise null.

  /** {@code result = old + appended}: the appended source's ranges shift right by {@code offset}. */
  public static Cell append(Object oldValue, Object result, Object appended, int offset) {
    return op(result, Op.append(offset), cellOf(oldValue), cellOf(appended));
  }

  public static Cell subset(Object source, Object result, int from, int to) {
    return op(result, Op.subset(from, to), cellOf(source), null);
  }

  public static Cell insert(Object source, Object result, int position, int length, Object inserted) {
    return op(result, Op.insert(position, length), cellOf(source), cellOf(inserted));
  }

  public static Cell delete(Object source, Object result, int from, int to) {
    return op(result, Op.delete(from, to), cellOf(source), null);
  }

  public static Cell replace(
      Object source, Object result, int from, int to, int newLength, Object inserted) {
    return op(result, Op.replace(from, to, newLength), cellOf(source), cellOf(inserted));
  }

  public static Cell trim(Object source, Object result, int left, int right) {
    return op(result, Op.trim(left, right), cellOf(source), null);
  }

  public static Cell caseChange(Object source, Object result) {
    return op(result, Op.caseChange(), cellOf(source), null);
  }

  public static Cell format(Object result, Object... parts) {
    return op(result, Op.format(), lastCell(parts), null);
  }

  public static Cell overwrite(Object source, Object result, int position, int length, Object replacement) {
    return op(result, Op.overwrite(position, length), cellOf(source), cellOf(replacement));
  }

  public static Cell decode(Object source, Object result) {
    return op(result, Op.decode(), cellOf(source), null);
  }

  /**
   * Split pieces: each piece inherits the parent's sources whole, so a payload in any piece stays
   * tainted. The pieces are not attached here; call {@link #pieceOf} after assigning the value.
   */
  public static Cell[] splitPieces(Object parent, int[] pieceLengths) {
    if (parent == null || pieceLengths == null) {
      return new Cell[0];
    }
    Scope scope = requireScope();
    Cell base = cellOf(parent);
    Cell[] out = new Cell[pieceLengths.length];
    for (int i = 0; i < pieceLengths.length; i++) {
      Cell piece =
          new Cell.Builder(scope)
              .length(pieceLengths[i])
              .source(base == null ? SourceSet.EMPTY : base.sources)
              .op(Op.split())
              .child(base)
              .build();
      out[i] = scope.pool.intern(piece);
      if (out[i] != piece) {
        scope.stats.interningHits++;
      }
      scope.stats.cellsInterned++;
    }
    return out;
  }

  /** Attach an already-built piece cell to its value (the piece's text). */
  public static Cell attach(Object value, Cell cell) {
    if (value == null || cell == null) {
      return null;
    }
    Scope scope = requireScope();
    if (overCap(scope, value)) {
      return cell;
    }
    scope.marks.put(value, cell);
    return cell;
  }

  /** Attach a derived cell to {@code value}; its sources are the union of the inputs'. */
  public static Cell op(Object value, Op op, Cell a, Cell b) {
    if (value == null || op == null) {
      return null;
    }
    Scope scope = requireScope();
    SourceSet base = a == null ? SourceSet.EMPTY : a.sources;
    SourceSet sources = b == null ? base : base.union(b.sources);
    Cell.Builder builder =
        new Cell.Builder(scope)
            .lengthOf(value)
            .source(sources)
            .op(op)
            .child(a)
            .b(b);
    return internDerived(scope, value, builder);
  }

  // ---- queries ----

  /** Intern a source label and return its ref (root or the stored derivation). */
  public static SourceRef sourceRef(String label) {
    Scope scope = requireScope();
    return scope.sources.ref(label);
  }

  /** Record a derived source: {@code label} came from {@code parent} via {@code via}. */
  public static SourceRef derive(String label, SourceRef parent, String via) {
    Scope scope = requireScope();
    return scope.sources.derive(label, parent, via);
  }

  /** The source lineage of {@code value}: root inputs first, derived forms last. */
  public static List<String> lineages(Object value) {
    Scope scope = CURRENT.get();
    Cell cell = scope == null || value == null ? null : scope.marks.get(value);
    if (cell == null) {
      return new ArrayList<String>();
    }
    List<String> out = new ArrayList<String>();
    for (int id : cell.sources.ids()) {
      SourceRef ref = scope.sources.ref(id);
      out.addAll(ref == null ? new ArrayList<String>() : ref.lineage());
    }
    return out;
  }

  // ---- graph GC ----

  /** Retain a root for {@code value} (it was bound earlier by tag/op). */
  public static void retain(Object value) {
    Scope scope = CURRENT.get();
    Cell cell = scope == null || value == null ? null : scope.marks.get(value);
    if (cell != null && !scope.roots.containsKey(cell)) {
      scope.roots.put(cell, Boolean.TRUE);
      scope.pool.retainRoot(cell, null);
    }
  }

  /**
   * Drop the root binding for {@code value} and release it if nothing else references it.
   *
   * <p>Roots are identity-keyed (two equal strings from two parameters are distinct data), so this
   * only releases when handed the same object that was tagged. To keep a caller who only has an
   * equal-but-different instance from silently leaking a root, pass the original object, or call
   * {@link #releaseScopeRoots()} at a natural boundary (a request's end already does this via
   * {@code closeScope}). This is the honest contract: identity is what the engine keys on.
   */
  public static void release(Object value) {
    Scope scope = CURRENT.get();
    if (scope == null || value == null) {
      return;
    }
    Cell previous = scope.marks.remove(value);
    if (previous != null && scope.roots.remove(previous) != null) {
      scope.pool.unrefRoot(previous);
    }
  }

  /** Drop every root binding in this scope (a checkpoint then reclaims what is unreachable). */
  public static void releaseScopeRoots() {
    Scope scope = CURRENT.get();
    if (scope == null) {
      return;
    }
    for (Cell cell : new java.util.ArrayList<Cell>(scope.roots.keySet())) {
      scope.pool.unrefRoot(cell);
    }
    scope.roots.clear();
    scope.marks.clear();
  }

  /** Set the graph budget: a checkpoint runs automatically once tracked cells exceed
   *  {@code maxNodes} (0 disables it). */
  public static void setCheckpointPolicy(int maxNodes) {
    Scope scope = requireScope();
    scope.maxNodes = maxNodes > 0 ? maxNodes : 0;
  }

  /**
   * Set the most values the current scope tracks before new identities are refused.
   *
   * <p>Default {@link #DEFAULT_MAX_TRACKED_VALUES}; a deployment tunes it with
   * {@code store.maxTrackedValues}. 0 or a negative number keeps the default (an unbounded store
   * is never a safe setting for a component that runs inside the application's request).
   *
   * @param maxValues the cap, or 0/negative for the default
   * @since 0.0.1
   */
  public static void setValueCap(int maxValues) {
    Scope scope = requireScope();
    scope.maxValues = maxValues > 0 ? maxValues : DEFAULT_MAX_TRACKED_VALUES;
  }

  /** Run a checkpoint now: collect cells the roots no longer reach and that are older than the
   *  given epoch. Roots only are passed so the mark starts from live values. */
  public static int checkpoint() {
    Scope scope = CURRENT.get();
    if (scope == null) {
      return 0;
    }
    return scope.pool.checkpoint(scope.roots.keySet());
  }

  /** Advance the generation; subsequent cells are younger than this epoch. */
  public static void advanceEpoch() {
    Scope scope = requireScope();
    scope.pool.advanceEpoch();
  }

  /** Graph size/observability for the current scope. */
  public static GraphStats graphStats() {
    Scope scope = CURRENT.get();
    if (scope == null) {
      return new GraphStats(0, 0, 0, 0, 0);
    }
    return new GraphStats(
        scope.pool.size(), scope.pool.indexed(), scope.roots.size(),
        scope.pool.currentEpoch(), scope.stats.maxCells);
  }

  // ---- query / traversal (no expansion) ----

  /** Whether {@code value} has any source whose label starts with {@code prefix} (bitset-level). */
  public static boolean hasSourcePrefix(Object value, String prefix) {
    Scope scope = CURRENT.get();
    Cell cell = scope == null || value == null ? null : scope.marks.get(value);
    if (cell == null || prefix == null) {
      return false;
    }
    for (int id : cell.sources.ids()) {
      String label = scope.sources.label(id);
      if (label != null && label.startsWith(prefix)) {
        return true;
      }
    }
    return false;
  }

  /** Number of distinct sources on {@code value}. */
  public static int sourceCount(Object value) {
    Cell cell = cellOf(value);
    return cell == null ? 0 : cell.sources.size();
  }

  /** Number of tags on {@code value}. */
  public static int tagCount(Object value) {
    Cell cell = cellOf(value);
    return cell == null ? 0 : cell.tags.size();
  }

  /** Field names of an object shape (empty for a string/source value). */
  public static List<String> fieldNames(Object value) {
    Cell cell = cellOf(value);
    return cell == null ? new ArrayList<String>() : new ArrayList<String>(cell.fields.keySet());
  }

  /** Element keys of a container shape (empty for a non-container). */
  public static List<String> elementKeys(Object value) {
    Cell cell = cellOf(value);
    return cell == null ? new ArrayList<String>() : new ArrayList<String>(cell.elements.keySet());
  }

  /** The shape of {@code value} as a tree: no slices are computed. */
  public static GraphDescription describe(Object value) {
    Scope scope = CURRENT.get();
    Cell cell = scope == null || value == null ? null : scope.marks.get(value);
    if (cell == null) {
      return new GraphDescription(0, 0, new ArrayList<String>(), new ArrayList<String>(),
          new ArrayList<String>(), new ArrayList<String>());
    }
    return new GraphDescription(
        cell.length, depth(cell, 0),
        new ArrayList<String>(cell.fields.keySet()),
        new ArrayList<String>(cell.elements.keySet()),
        cell.labels(scope.sources),
        Provenance.of(cell, scope.sources, 64).isEmpty()
            ? new ArrayList<String>()
            : java.util.Collections.<String>emptyList());
  }

  private static int depth(Cell cell, int depth) {
    if (cell == null || depth > 256) {
      return depth;
    }
    int d = depth;
    if (cell.a != null) {
      d = Math.max(d, depth(cell.a, depth + 1));
    }
    if (cell.b != null) {
      d = Math.max(d, depth(cell.b, depth + 1));
    }
    for (Cell f : cell.fields.values()) {
      d = Math.max(d, depth(f, depth + 1));
    }
    for (Cell e : cell.elements.values()) {
      d = Math.max(d, depth(e, depth + 1));
    }
    return d;
  }

  // ---- sub-tree access: the exact shape a sink cares about ----

  /** The shape of {@code value}'s field {@code name}; expand it directly for that field's slices. */
  public static Cell subtreeField(Object value, String name) {
    Cell cell = cellOf(value);
    return cell == null || name == null ? null : cell.fields.get(name);
  }

  /** The shape of {@code value}'s element {@code key}. */
  public static Cell subtreeElement(Object value, String key) {
    Cell cell = cellOf(value);
    return cell == null || key == null ? null : cell.elements.get(key);
  }

  /** Expand a cell directly (bypassing the value map), for sub-tree sinks. */
  public static List<Range> rangesOf(Cell cell) {
    Scope scope = requireScope();
    return expand(scope, cell);
  }

  // ---- merge two shapes into a new one ----

  /**
   * A new shape whose sources and tags are the union of {@code a} and {@code b}, with a {@code
   * Union} op tying the two child trees together. Expansion emits the slices of both children.
   * This is how {@code map.putAll}, {@code merge(dto)} and "two values into one" are modelled
   * without copying either tree.
   */
  public static Cell unionCells(Object result, Cell a, Cell b) {
    if (result == null) {
      return null;
    }
    Scope scope = requireScope();
    if (overCap(scope, result)) {
      return scope.marks.get(result);
    }
    SourceSet sources = a == null ? SourceSet.EMPTY : a.sources;
    TagSet tags = a == null ? TagSet.EMPTY : a.tags;
    if (b != null) {
      sources = sources.union(b.sources);
      tags = tags.union(b.tags);
    }
    Cell cell =
        scope.pool.intern(
            new Cell.Builder(scope)
                .lengthOf(result)
                .source(sources)
                .tags(tags)
                .op(Op.union())
                .child(a)
                .b(b)
                .build());
    scope.stats.cellsCreated++;
    scope.stats.maxCells = Math.max(scope.stats.maxCells, scope.pool.size());
    scope.probe.track(cell);
    Cell previous = scope.marks.put(result, cell);
    if (previous != null && previous != cell && scope.roots.containsKey(previous)) {
      scope.roots.remove(previous);
      scope.roots.put(cell, Boolean.TRUE);
      scope.pool.retainRoot(cell, previous);
    }
    maybeAutoCheckpoint(scope);
    return cell;
  }

  /** The logical reference count of {@code value}'s cell (a diagnostic; 0 = collectable). */
  public static int refCountOf(Object value) {
    Cell cell = cellOf(value);
    return cell == null ? 0 : cell.refCount;
  }

  /** The deformation history of {@code value}, oldest input first. */
  public static List<Provenance.Step> provenance(Object value) {
    Scope scope = CURRENT.get();
    Cell cell = scope == null || value == null ? null : scope.marks.get(value);
    if (cell == null) {
      return new ArrayList<Provenance.Step>();
    }
    return Provenance.of(cell, scope.sources, 256);
  }

  public static Cell cellOf(Object value) {
    Scope scope = CURRENT.get();
    return scope == null || value == null ? null : scope.marks.get(value);
  }

  public static boolean isTainted(Object value) {
    Cell cell = cellOf(value);
    return cell != null && cell.isTainted();
  }

  public static List<String> sources(Object value) {
    Scope scope = CURRENT.get();
    Cell cell = scope == null || value == null ? null : scope.marks.get(value);
    return cell == null ? new ArrayList<String>() : cell.labels(scope.sources);
  }

  /** Expanded, merged, capped slices of {@code value}; cached per cell. */
  public static List<Range> ranges(Object value) {
    Scope scope = CURRENT.get();
    Cell cell = scope == null || value == null ? null : scope.marks.get(value);
    if (cell == null) {
      return new ArrayList<Range>();
    }
    return expand(scope, cell);
  }

  // ---- logical value (L4) ----

  /**
   * The logical data identity for {@code value}, interning one per unique source+tag set so N
   * objects carrying the same logical datum share one row. The value's current cell adopts it.
   */
  public static TaintValue valueOf(Object value, String name) {
    if (value == null) {
      return null;
    }
    Scope scope = requireScope();
    Cell cell = scope.marks.get(value);
    if (cell == null) {
      return null;
    }
    TaintValue v = scope.values.intern(name, cell.sources, cell.tags);
    scope.stats.valueInterns++;
    scope.cellValues.put(cell, v);
    return v;
  }

  /** The logical value attached to {@code value}, or null. */
  public static TaintValue value(Object value) {
    Scope scope = CURRENT.get();
    Cell cell = scope == null || value == null ? null : scope.marks.get(value);
    return cell == null ? null : scope.cellValues.get(cell);
  }

  // ---- tags (L1/L2) ----

  /** Add tags to {@code value}; the tags travel with its shape from now on. */
  public static Cell tagValues(Object value, String... tagNames) {
    if (value == null || tagNames == null) {
      return null;
    }
    Scope scope = requireScope();
    Cell current = scope.marks.get(value);
    TagSet tags = current == null ? TagSet.EMPTY : current.tags;
    for (String name : tagNames) {
      tags = tags.union(TagSet.of(scope.tags.intern(name)));
      scope.stats.tagInterns++;
    }
    if (current != null && tags == current.tags) {
      return current;
    }
    return internValue(scope, value,
        new Cell.Builder(scope)
            .lengthOf(value)
            .source(current == null ? SourceSet.EMPTY : current.sources)
            .tags(tags)
            .op(Op.keep())
            .child(current));
  }

  /** The tag names carried by {@code value}. */
  public static List<String> tags(Object value) {
    Scope scope = CURRENT.get();
    Cell cell = scope == null || value == null ? null : scope.marks.get(value);
    if (cell == null) {
      return new ArrayList<String>();
    }
    List<String> out = new ArrayList<String>();
    for (int id : cell.tags.ids()) {
      String name = scope.tags.name(id);
      if (name != null) {
        out.add(name);
      }
    }
    return out;
  }

  /** Whether {@code value} carries tag {@code tagName}. */
  public static boolean hasTag(Object value, String tagName) {
    Scope scope = CURRENT.get();
    Cell cell = scope == null || value == null ? null : scope.marks.get(value);
    if (cell == null || tagName == null) {
      return false;
    }
    Integer id = scope.tags.entry(tagName);
    return id != null && cell.tags.contains(id.intValue());
  }

  // ---- encode / validate (op with tag semantics) ----

  /** {@code result} is {@code source} put through an encoder that proves {@code encoding}. */
  public static Cell encode(Object source, Object result, String encoding) {
    return op(result, Op.encode(), cellOf(source), null, encoding, true);
  }

  /** {@code result} is {@code source} after a validator proved {@code tag} (e.g. validated). */
  public static Cell validate(Object source, Object result, String tag) {
    return op(result, Op.keep(), cellOf(source), null, tag, true);
  }

  // ---- structure: fields and elements ----

  /** Read field {@code name} of {@code holder} as its own tainted datum. */
  public static Cell fieldOf(Object fieldValue, Object holder, String name) {
    if (fieldValue == null) {
      return null;
    }
    Scope scope = requireScope();
    Cell holderCell = scope.marks.get(holder);
    Cell read = holderCell == null ? null : holderCell.fields.get(name);
    if (read != null && scope.marks.get(fieldValue) == null && !overCap(scope, fieldValue)) {
      scope.marks.put(fieldValue, read);
    }
    return read;
  }

  /** Write {@code fieldShape} into {@code holder}'s field {@code name}; returns the new holder cell. */
  public static Cell writeField(Object holder, String name, Cell fieldShape) {
    if (holder == null || name == null || fieldShape == null) {
      return cellOf(holder);
    }
    Scope scope = requireScope();
    Cell current = scope.marks.get(holder);
    java.util.Map<String, Cell> fields =
        new java.util.LinkedHashMap<String, Cell>(
            current == null ? java.util.Collections.<String, Cell>emptyMap() : current.fields);
    fields.put(name, fieldShape);
    return internValue(scope, holder,
        new Cell.Builder(scope)
            .length(0)
            .source(current == null ? fieldShape.sources : current.sources.union(fieldShape.sources))
            .tags(current == null ? TagSet.EMPTY : current.tags)
            .op(Op.keep())
            .fields(fields));
  }

  /** Read element {@code key} (an index or map key as text) of {@code container}. */
  public static Cell elementOf(Object elementValue, Object container, String key) {
    if (elementValue == null) {
      return null;
    }
    Scope scope = requireScope();
    Cell containerCell = scope.marks.get(container);
    Cell read = containerCell == null ? null : containerCell.elements.get(key);
    if (read != null && scope.marks.get(elementValue) == null && !overCap(scope, elementValue)) {
      scope.marks.put(elementValue, read);
    }
    return read;
  }

  /** Put {@code elementShape} into {@code container}'s element {@code key}. */
  public static Cell writeElement(Object container, String key, Cell elementShape) {
    if (container == null || key == null || elementShape == null) {
      return cellOf(container);
    }
    Scope scope = requireScope();
    Cell current = scope.marks.get(container);
    java.util.Map<String, Cell> elements =
        new java.util.LinkedHashMap<String, Cell>(
            current == null ? java.util.Collections.<String, Cell>emptyMap() : current.elements);
    elements.put(key, elementShape);
    return internValue(scope, container,
        new Cell.Builder(scope)
            .length(0)
            .source(current == null ? elementShape.sources : current.sources.union(elementShape.sources))
            .tags(current == null ? TagSet.EMPTY : current.tags)
            .op(Op.keep())
            .elements(elements));
  }

  private static Cell op(
      Object value, Op op, Cell a, Cell b, String tagName, boolean addTag) {
    if (value == null || op == null) {
      return null;
    }
    Scope scope = requireScope();
    SourceSet base = a == null ? SourceSet.EMPTY : a.sources;
    SourceSet sources = b == null ? base : base.union(b.sources);
    TagSet tags = a == null ? TagSet.EMPTY : a.tags;
    if (addTag && tagName != null) {
      tags = tags.union(TagSet.of(scope.tags.intern(tagName)));
    }
    return internValue(scope, value,
        new Cell.Builder(scope)
            .lengthOf(value)
            .source(sources)
            .tags(tags)
            .op(op)
            .child(a)
            .b(b));
  }

  /** How many logical values the current scope has interned. */
  /** How many tracked cells are still strongly reachable (leak/diagnostic probe). */
  public static int aliveCells() {
    Scope scope = CURRENT.get();
    return scope == null ? 0 : scope.probe.alive();
  }

  public static int valuesCount() {
    Scope scope = CURRENT.get();
    return scope == null ? 0 : scope.values.size();
  }

  /** How many values (objects) this scope's value index currently holds (the cap's subject). */
  public static int trackedValues() {
    Scope scope = CURRENT.get();
    return scope == null ? 0 : scope.marks.size();
  }

  // ---- execution subgraph ----

  /** Begin an execution trace (an interface call) on this thread's scope. */
  public static Trace beginTrace(String name) {
    Scope scope = requireScope();
    Trace trace = new Trace(scope.nextTraceId++, name, scope);
    scope.trace = trace;
    return trace;
  }

  /** Close the current trace: it keeps its flows and metadata; the scope outlives it. */
  public static Trace endTrace(Trace trace) {
    if (trace != null) {
      trace.close();
    }
    Scope scope = CURRENT.get();
    if (scope != null && scope.trace == trace) {
      scope.trace = null;
    }
    return trace;
  }

  /** The trace currently recording on this thread, or null. */
  public static Trace trace() {
    Scope scope = CURRENT.get();
    return scope == null ? null : scope.trace;
  }

  public static StoreStats stats() {
    Scope scope = CURRENT.get();
    return scope == null ? new StoreStats() : scope.stats;
  }

  /** Open a scope only if none is active; used by the decoder before it builds cells. */
  static void openScopeIfNeeded() {
    if (CURRENT.get() == null) {
      CURRENT.set(new Scope());
    }
  }

  /** Build a cell from decoded fields and intern it (used by {@link GraphCodec}). */
  static Cell newCellForDecode(
      int length, boolean objectLevel, SourceSet sources, TagSet tags, Op op, Cell a, Cell b,
      java.util.Map<String, Cell> fields, java.util.Map<String, Cell> elements) {
    Scope scope = requireScope();
    return scope.pool.intern(
        new Cell(scope.pool.nextId(), length, objectLevel, sources, tags, null, op, a, b,
            fields, elements));
  }

  /** Character length of a value for the store's length index. */
  static int lengthOf(Object value) {
    return value instanceof CharSequence ? ((CharSequence) value).length() : 0;
  }

  // ---- snapshots ----

  /** A copy of this thread's marks, for a cross-thread hand-off. */
  public static Object snapshot() {
    Scope scope = CURRENT.get();
    if (scope == null) {
      return null;
    }
    Snapshot snapshot = new Snapshot();
    for (Map.Entry<String, Integer> e : scope.sources.entries()) {
      snapshot.sources.intern(e.getKey());
    }
    snapshot.marks.putAll(scope.marks);
    return snapshot;
  }

  /** Install {@code snapshot} on this thread, replacing its scope. */
  public static void restore(Object snapshot) {
    if (!(snapshot instanceof Snapshot)) {
      return;
    }
    Snapshot s = (Snapshot) snapshot;
    Scope scope = new Scope();
    for (Map.Entry<String, Integer> e : s.sources.entries()) {
      scope.sources.intern(e.getKey());
    }
    IdentityHashMap<Cell, Cell> resolved = new IdentityHashMap<Cell, Cell>();
    for (Map.Entry<Object, Cell> e : s.marks.entrySet()) {
      scope.marks.put(e.getKey(), restoreCell(scope, e.getValue(), resolved));
    }
    CURRENT.set(scope);
  }

  private static Cell restoreCell(Scope scope, Cell cell, IdentityHashMap<Cell, Cell> resolved) {
    if (cell == null) {
      return null;
    }
    Cell done = resolved.get(cell);
    if (done != null) {
      return done;
    }
    Cell a = restoreCell(scope, cell.a, resolved);
    Cell b = restoreCell(scope, cell.b, resolved);
    Cell built =
        new Cell(scope.pool.nextId(), cell.length, cell.objectLevel, cell.sources, cell.op, a, b);
    Cell interned = scope.pool.intern(built);
    resolved.put(cell, interned);
    return interned;
  }

  // ---- internals ----

  private static Scope requireScope() {
    Scope scope = CURRENT.get();
    if (scope == null) {
      scope = new Scope();
      CURRENT.set(scope);
    }
    return scope;
  }

  /**
   * The in-request collector: run one mark-and-sweep when the graph has grown past the budget.
   *
   * <p>Two guards keep this from becoming a quadratic tax on a request whose graph is almost
   * entirely live. First, a checkpoint that reclaims nothing doubles the budget: re-marking the
   * same live set every few thousand writes is pure cost, so the next one waits further
   * ({@code sinceCheckpoint} is the countdown, measured in cells). Second, a checkpoint runs at
   * most once per {@code maxNodes} cells written, which bounds its share of the request's work
   * even when it keeps reclaiming (the live set is dropping) and the doubling resets.
   */
  private static void maybeAutoCheckpoint(Scope scope) {
    if (scope.maxNodes <= 0) {
      return;
    }
    int live = scope.pool.size();
    if (live <= scope.maxNodes) {
      scope.sinceCheckpoint = 0;
      return;
    }
    if (scope.sinceCheckpoint > 0) {
      scope.sinceCheckpoint--;
      return;
    }
    int released = scope.pool.checkpoint(scope.marks.values());
    scope.stats.checkpoints++;
    // A sweep that found nothing new to free is paying to re-mark the same live set: back off by
    // doubling the budget so the next one is further away. A sweep that freed something keeps
    // the budget, because the graph is churning.
    if (released == 0) {
      scope.maxNodes = scope.maxNodes > (1 << 22) ? scope.maxNodes : scope.maxNodes * 2;
    }
    scope.sinceCheckpoint = scope.maxNodes;
  }

  /**
   * Bind a derived value's cell in the scope's value map <em>without</em> counting it as a new root
   * when the value is only an intermediate. Deformations call this for the result: the result is
   * reachable by whoever asked for it, and the input values keep whatever root state they had. This
   * is what removes the "every intermediate is a root" cost — a caller never has to release the
   * hundreds of intermediate shapes a chain builds.
   */
  private static Cell internDerived(Scope scope, Object value, Cell.Builder builder) {
    // A value already known keeps resolving its shape; only a NEW entry can push past the cap.
    if (overCap(scope, value)) {
      return scope.marks.get(value);
    }
    Cell cell = scope.pool.intern(builder.build());
    scope.stats.cellsCreated++;
    scope.stats.maxCells = Math.max(scope.stats.maxCells, scope.pool.size());
    scope.probe.track(cell);
    // Index the derived value so later ops can find it, but do not make it a root: a value is
    // alive because someone holds it, and only an explicit retain() or a source tag makes it one.
    Cell previous = scope.marks.put(value, cell);
    if (previous != null && previous != cell && scope.roots.containsKey(previous)) {
      scope.roots.remove(previous);
      scope.roots.put(cell, Boolean.TRUE);
      scope.pool.retainRoot(cell, previous);
    }
    maybeAutoCheckpoint(scope);
    return cell;
  }

  private static Cell internValue(Scope scope, Object value, Cell.Builder builder) {
    if (overCap(scope, value)) {
      return scope.marks.get(value);
    }
    Cell candidate = builder.build();
    Cell cell = scope.pool.intern(candidate);
    if (cell != candidate) {
      scope.stats.interningHits++;
    }

    scope.stats.cellsCreated++;
    scope.stats.maxCells = Math.max(scope.stats.maxCells, scope.pool.size());
    scope.probe.track(cell);
    Cell previous = scope.marks.put(value, cell);
    if (previous != null && previous != cell) {
      scope.roots.remove(previous);
    }
    if (!scope.roots.containsKey(cell)) {
      scope.roots.put(cell, Boolean.TRUE);
      scope.pool.retainRoot(cell, previous == cell ? null : previous);
    }
    maybeAutoCheckpoint(scope);
    return cell;
  }

  /**
   * Whether a NEW value must be refused because this scope already tracks the cap.
   *
   * <p>Only new identities are refused: a value that already has a shape keeps updating it, so a
   * request that has hit the cap still follows the data it already knew (a long-built string keeps
   * its slices) instead of silently going blind mid-request. The overflow is reported once per
   * scope so an operator can see that the store ceded the rest of this request.
   */
  private static boolean overCap(Scope scope, Object value) {
    if (scope.maxValues <= 0 || scope.marks.size() < scope.maxValues) {
      return false;
    }
    if (scope.marks.containsKey(value)) {
      return false;
    }
    if (!scope.overflowed) {
      scope.overflowed = true;
      System.err.println(
          "[open-iast-store] scope reached " + scope.maxValues
              + " tracked values; new values are not tracked for the rest of this request");
    }
    return true;
  }

  private static List<Range> expand(Scope scope, Cell cell) {
    List<Range> cached = scope.cache.get(cell);
    if (cached != null) {
      scope.stats.expansionCacheHits++;
      return cached;
    }
    List<Range> ranges =
        Expander.expand(cell, scope.sources, scope.maxDepth, TaintGraph.MAX_SLICES);
    scope.stats.expansions++;
    scope.cache.put(cell, ranges);
    return ranges;
  }

  private static Cell lastCell(Object[] parts) {
    Cell last = null;
    if (parts != null) {
      for (Object part : parts) {
        Cell c = cellOf(part);
        if (c != null) {
          last = c;
        }
      }
    }
    return last;
  }

  /** A request's whole state: values, sources and one capped expansion cache. */
  static final class Scope {
    final CellPool pool = new CellPool();
    final SourceTable sources = new SourceTable();
    final TagTable tags = new TagTable();
    final TaintValuePool values = new TaintValuePool();
    /** value -> its current shape (a pure index; NOT a root set). */
    final IdentityHashMap<Object, Cell> marks = new IdentityHashMap<Object, Cell>();
    /** Explicit roots: only these keep the graph alive between checkpoints. */
    final IdentityHashMap<Cell, Boolean> roots = new IdentityHashMap<Cell, Boolean>();
    final IdentityHashMap<Cell, TaintValue> cellValues = new IdentityHashMap<Cell, TaintValue>();
    final LinkedHashMap<Cell, List<Range>> cache = new LimitedCache();
    final StoreStats stats = new StoreStats();
    final LeakProbe probe = new LeakProbe();
    final int maxDepth = DEFAULT_MAX_DEPTH;
    /** Budget: when tracked cells exceed this, a checkpoint runs automatically. 0 = off. */
    int maxNodes = 0;
    /** The most values this scope tracks before new identities are refused (see {@link #overCap}). */
    int maxValues = DEFAULT_MAX_TRACKED_VALUES;
    /** Whether the cap notice for this scope has been printed; one line, not one per value. */
    boolean overflowed;
    /** Countdown to the next automatic checkpoint; avoids collecting on every propagation. */
    int sinceCheckpoint = 0;
    /** The execution trace currently recording, if any. */
    Trace trace;
    /** Monotonic trace id within the scope. */
    long nextTraceId = 1;
  }

  /** Weak handles to every cell this scope ever interned, for leak tests and diagnostics. */
  static final class LeakProbe {
    private final java.util.List<java.lang.ref.WeakReference<Cell>> live =
        new java.util.ArrayList<java.lang.ref.WeakReference<Cell>>();

    synchronized void track(Cell cell) {
      live.add(new java.lang.ref.WeakReference<Cell>(cell));
    }

    synchronized void clear() {
      live.clear();
    }

    /** Number of tracked cells still strongly reachable. */
    synchronized int alive() {
      int n = 0;
      for (java.lang.ref.WeakReference<Cell> w : live) {
        if (w.get() != null) {
          n++;
        }
      }
      return n;
    }
  }

  /** An LRU cache of expanded slices, capped so a long request cannot grow it without bound. */
  private static final class LimitedCache extends LinkedHashMap<Cell, List<Range>> {
    private static final long serialVersionUID = 1L;

    LimitedCache() {
      super(16, 0.75f, true);
    }

    @Override
    protected boolean removeEldestEntry(Map.Entry<Cell, List<Range>> eldest) {
      return size() > EXPAND_CACHE;
    }
  }

  /** Transportable copy of a scope's marks, for a cross-thread hand-off. */
  public static final class Snapshot {
    /** value -> its current shape (a pure index; NOT a root set). */
    final IdentityHashMap<Object, Cell> marks = new IdentityHashMap<Object, Cell>();
    /** Explicit roots: only these keep the graph alive between checkpoints. */
    final IdentityHashMap<Cell, Boolean> roots = new IdentityHashMap<Cell, Boolean>();
    final SourceTable sources = new SourceTable();
  }
}
