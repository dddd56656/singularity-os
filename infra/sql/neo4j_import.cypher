// Neo4j 5 Community schema & import template for singularity-os Knowledge Graph.
// Option A (zero plugin): run exported `triples.cypher` directly via cypher-shell or Neo4j Browser.
// Option B (APOC JSONL): mount `triples.jsonl` into `/var/lib/neo4j/import/` and enable APOC.
// Option C (CSV): convert JSONL to CSV and use native LOAD CSV WITH HEADERS.

// 1) Schema constraints and indexes
CREATE CONSTRAINT entity_name_unique IF NOT EXISTS
FOR (e:Entity) REQUIRE e.name IS UNIQUE;

CREATE INDEX entity_type_idx IF NOT EXISTS
FOR (e:Entity) ON (e.entity_type);

// 2) Option B — Load from JSONL with APOC
// CALL apoc.load.json('file:///triples.jsonl') YIELD value AS row
// MERGE (s:Entity {name: row.subject})
//   ON CREATE SET s.entity_type = row.subject_type
// MERGE (o:Entity {name: row.object})
//   ON CREATE SET o.entity_type = row.object_type
// MERGE (s)-[r:RELATION {type: row.predicate}]->(o)
//   SET r.confidence = row.confidence,
//       r.source_page = row.source_page,
//       r.evidence = row.evidence,
//       r.extractor = row.extractor;

// 3) Option C — Load from CSV without APOC
// LOAD CSV WITH HEADERS FROM 'file:///triples.csv' AS row
// MERGE (s:Entity {name: row.subject})
//   ON CREATE SET s.entity_type = row.subject_type
// MERGE (o:Entity {name: row.object})
//   ON CREATE SET o.entity_type = row.object_type
// MERGE (s)-[r:RELATION {type: row.predicate}]->(o)
//   SET r.confidence = toFloat(row.confidence),
//       r.source_page = toInteger(row.source_page),
//       r.evidence = row.evidence;

// 4) Verification queries
MATCH (e:Entity)
RETURN e.entity_type AS type, count(*) AS cnt
ORDER BY cnt DESC;

MATCH (s:Entity)-[r:RELATION]->(o:Entity)
RETURN s.name AS subject, r.type AS predicate, o.name AS object,
       r.confidence AS conf, r.source_page AS page
ORDER BY page, subject
LIMIT 50;
