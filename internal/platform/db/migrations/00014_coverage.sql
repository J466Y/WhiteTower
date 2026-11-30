-- +goose Up
-- Coverage levels (plan P1-04, pull request 6a; INV-08; the requirements'
-- glossary, "Coverage level").
--
-- The period within which a credential's use, an enforcement point's
-- decisions and a halt or a drill count, one period for C1, C2 and C3 (the
-- maintainer's decision of 2026-11-30). The inventory reads it at use.
INSERT INTO whitetower.settings (key, value) VALUES
  ('inventory.coverage_period_days', '90');

-- When each instance last reported a decision on each agent that it serves,
-- which coverage C2 reads. Plan P1-07 writes it when it accepts decision
-- events: from the application's clock, at most once a minute per pair, and
-- never in the transaction of a state or a halt acknowledgement. The audit
-- log keeps the decisions themselves, but stamps them with the database's
-- clock and the module's, never the application's. The table stands apart
-- from instance_agents, whose rows state acknowledgements update and the
-- spread of blocks reads, so that decisions never wait for those rows, nor
-- make them wait (NFR-03, NFR-24; the maintainer's decision of 2026-11-30).
CREATE TABLE whitetower.instance_agent_decisions (
  instance_id      uuid NOT NULL REFERENCES whitetower.module_instances (id),
  agent_id         uuid NOT NULL REFERENCES whitetower.agents (id),
  last_decision_at timestamptz NOT NULL,
  PRIMARY KEY (instance_id, agent_id)
);
CREATE INDEX instance_agent_decisions_by_agent ON whitetower.instance_agent_decisions (agent_id);

-- Privileges of the runtime role: the upsert of the time of a decision.
-- Nothing deletes a row.
GRANT SELECT, INSERT, UPDATE ON whitetower.instance_agent_decisions TO whitetower_runtime;
