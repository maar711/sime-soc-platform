# SIME Phase 1 — Database Audit

_Generated 2026-10-31T04:27:30.326502_

## 1. Database Identity

- current_database: `soc_platform`
- current_user: `postgres`
- session_user: `postgres`
- db_owner: `postgres`
- server_version: `18.4`
- sequences: `1`
- distinct table owners: `{'soc_app'}`

## 2. Migration History

### migration_backend

- heads: `5637c15ca53a`
- revisions: `1`
  - `5637c15ca53a` down=`None` file=`5637c15ca53a_initial_schema.py`

### migration_database

- heads: `0004_normalized_events`
- revisions: `5`
  - `0004_normalized_events` down=`0003_log_sources_uc03` file=`20261030_0004_normalized_events.py`
  - `0003_log_sources_uc03` down=`0003_audit_actions` file=`20260925_0001_log_sources_uc03.py`
  - `0003_audit_actions` down=`0002_assets_alerts_ops` file=`20260922_1200_audit_actions.py`
  - `0002_assets_alerts_ops` down=`0001_identity_and_config` file=`20260922_1100_assets_alerts_ops.py`
  - `0001_identity_and_config` down=`None` file=`20260922_1000_identity_and_config.py`

## 3. ORM Inventory

- ORM tables: `27`
`alert_notes, alerts_state, api_keys, asset_group_members, asset_groups, asset_identifiers, assets, audit_log, collectors, dlq_records, event_notes, fp_feedback, handoff_subscriptions, integrations, log_sources, login_audit, normalized_events, permissions, role_data_scopes, role_permissions, roles, rules, saved_views, sessions, system_settings, user_roles, users`

## 4. Schema Discrepancies

### `alert_notes` — both
### `alerts_state` — both
### `api_keys` — both
### `asset_group_members` — both
### `asset_groups` — both
### `asset_identifiers` — both
### `assets` — both
### `audit_log` — both
### `collectors` — both
### `dlq_records` — both
### `event_notes` — both
### `fp_feedback` — both
### `handoff_subscriptions` — both
### `integrations` — both
### `log_sources` — both
### `login_audit` — both
### `normalized_events` — MODEL_ONLY_MISSING_IN_LIVE
### `permissions` — both
### `role_data_scopes` — both
### `role_permissions` — both
### `roles` — both
### `rules` — both
### `saved_views` — both
### `sessions` — both
### `system_settings` — both
### `user_roles` — both
### `users` — both

## 5. normalized_events ORM

Columns:
- `event_id` VARCHAR(64) nullable=False
- `raw_ref` VARCHAR(255) nullable=True
- `event_timestamp` DATETIME nullable=False
- `source_type` VARCHAR(32) nullable=False
- `source_name` VARCHAR(128) nullable=True
- `source_ip` VARCHAR(64) nullable=True
- `destination_ip` VARCHAR(64) nullable=True
- `hostname` VARCHAR(128) nullable=True
- `asset_id` VARCHAR(64) nullable=True
- `event_category` VARCHAR(64) nullable=True
- `event_action` VARCHAR(96) nullable=True
- `event_outcome` VARCHAR(24) nullable=True
- `severity` SMALLINT nullable=False
- `severity_label` VARCHAR(24) nullable=True
- `username` VARCHAR(128) nullable=True
- `rule_id` VARCHAR(32) nullable=True
- `quality_status` VARCHAR(16) nullable=False
- `parser_name` VARCHAR(96) nullable=True
- `dropped_fields` JSONB nullable=True
- `payload` JSONB nullable=False
- `raw_message` TEXT nullable=True
- `collectors_ref` JSONB nullable=True
- `id` BIGINT nullable=False
- `created_at` DATETIME nullable=False
Indexes:
- `ix_normalized_events_asset` on ['asset_id']
- `ix_normalized_events_ts` on ['event_timestamp']
- `ix_normalized_events_search` on ['source_ip', 'hostname']
- `ix_normalized_events_severity` on ['severity']
- `ix_normalized_events_source` on ['source_type', 'event_timestamp']

## 6. Raw Event Architecture

- `raw_events` in `backend\app\modules\events\service.py`
- `raw_events` in `reports\database_audit.md`
- `raw_payload` in `backend\agents\sime_agent\__init__.py`
- `raw_payload` in `backend\agents\sime_agent\base.py`
- `raw_payload` in `backend\agents\sime_agent\linux_agent.py`
- `raw_payload` in `backend\agents\sime_agent\windows_agent.py`
- `raw_payload` in `reports\database_audit.md`
- `raw_ref` in `backend\app\db\models\events.py`
- `raw_ref` in `backend\app\db\models\quality.py`
- `raw_ref` in `backend\app\modules\authentication\service.py`
- `raw_ref` in `backend\app\modules\events\pg_repository.py`
- `raw_ref` in `backend\app\modules\ingestion\service.py`
- `raw_ref` in `backend\app\modules\normalization\service.py`
- `raw_ref` in `backend\migrations\versions\5637c15ca53a_initial_schema.py`
- `raw_ref` in `database\SCHEMA.md`
- `raw_ref` in `database\migrations\versions\20260922_1100_assets_alerts_ops.py`
- `raw_ref` in `database\migrations\versions\20261030_0004_normalized_events.py`
- `raw_ref` in `docs\implementation-audit.md`
- `raw_ref` in `documentation\ARCHITECTURE.md`
- `raw_ref` in `reports\database_audit.md`
- `raw_written` in `backend\app\modules\ingestion\router.py`
- `raw_written` in `backend\app\modules\ingestion\service.py`
- `raw_written` in `reports\database_audit.md`
