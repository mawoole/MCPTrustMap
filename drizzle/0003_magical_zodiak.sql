CREATE TABLE `ai_asset_edges` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`external_key` text NOT NULL,
	`source_key` text NOT NULL,
	`target_key` text NOT NULL,
	`relation` text NOT NULL,
	`source` text NOT NULL,
	`agent_id` text,
	`observed_at` integer NOT NULL,
	`updated_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `ai_asset_edges_organization_external_uidx` ON `ai_asset_edges` (`organization_id`,`external_key`);--> statement-breakpoint
CREATE INDEX `ai_asset_edges_organization_relation_idx` ON `ai_asset_edges` (`organization_id`,`relation`);--> statement-breakpoint
CREATE INDEX `ai_asset_edges_agent_idx` ON `ai_asset_edges` (`agent_id`);--> statement-breakpoint
CREATE TABLE `ai_asset_nodes` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`external_key` text NOT NULL,
	`type` text NOT NULL,
	`name` text NOT NULL,
	`status` text NOT NULL,
	`risk` integer NOT NULL,
	`metadata` text NOT NULL,
	`source` text NOT NULL,
	`agent_id` text,
	`observed_at` integer NOT NULL,
	`updated_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `ai_asset_nodes_organization_external_uidx` ON `ai_asset_nodes` (`organization_id`,`external_key`);--> statement-breakpoint
CREATE INDEX `ai_asset_nodes_organization_type_idx` ON `ai_asset_nodes` (`organization_id`,`type`);--> statement-breakpoint
CREATE INDEX `ai_asset_nodes_agent_idx` ON `ai_asset_nodes` (`agent_id`);--> statement-breakpoint
CREATE TABLE `runtime_events` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`created_at` integer NOT NULL,
	`actor_hash` text NOT NULL,
	`agent_id` text,
	`server_name` text NOT NULL,
	`tool_name` text NOT NULL,
	`operation` text NOT NULL,
	`data_class` text NOT NULL,
	`destination_trust` text NOT NULL,
	`risk` integer NOT NULL,
	`decision` text NOT NULL,
	`enforced` integer NOT NULL,
	`policy_key` text,
	`reason` text NOT NULL,
	`correlation_id` text
);
--> statement-breakpoint
CREATE INDEX `runtime_events_organization_created_idx` ON `runtime_events` (`organization_id`,`created_at`);--> statement-breakpoint
CREATE INDEX `runtime_events_organization_decision_idx` ON `runtime_events` (`organization_id`,`decision`);--> statement-breakpoint
CREATE INDEX `runtime_events_agent_idx` ON `runtime_events` (`agent_id`);--> statement-breakpoint
CREATE TABLE `runtime_policies` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`policy_key` text NOT NULL,
	`name` text NOT NULL,
	`description` text NOT NULL,
	`enabled` integer NOT NULL,
	`priority` integer NOT NULL,
	`mode` text NOT NULL,
	`effect` text NOT NULL,
	`conditions` text NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `runtime_policies_organization_key_uidx` ON `runtime_policies` (`organization_id`,`policy_key`);--> statement-breakpoint
CREATE INDEX `runtime_policies_organization_priority_idx` ON `runtime_policies` (`organization_id`,`priority`);--> statement-breakpoint
CREATE TABLE `trustmap_agents` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`name` text NOT NULL,
	`platform` text NOT NULL,
	`version` text NOT NULL,
	`token_hash` text NOT NULL,
	`token_prefix` text NOT NULL,
	`created_by_hash` text NOT NULL,
	`created_at` integer NOT NULL,
	`last_seen_at` integer,
	`revoked_at` integer
);
--> statement-breakpoint
CREATE UNIQUE INDEX `trustmap_agents_token_hash_uidx` ON `trustmap_agents` (`token_hash`);--> statement-breakpoint
CREATE INDEX `trustmap_agents_organization_created_idx` ON `trustmap_agents` (`organization_id`,`created_at`);
--> statement-breakpoint
PRAGMA optimize;
