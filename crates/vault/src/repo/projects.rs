//! `vault_projects` and, in [`environments`], `vault_environments`.

use aio_ops_db::sqlx::{self, SqliteConnection};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectRow {
    pub id: String,
    pub slug: String,
    pub name: String,
    /// `server_app` or `external`.
    pub kind: String,
    pub app_ref: Option<String>,
    /// Policy JSON (`operator_write_envs`, `cli_prod_requires_sudo`).
    pub policy: String,
    pub created_at: i64,
    pub archived_at: Option<i64>,
}

pub async fn insert(db: &mut SqliteConnection, p: &ProjectRow) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "INSERT INTO vault_projects (id, slug, name, kind, app_ref, policy, created_at, archived_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        p.id,
        p.slug,
        p.name,
        p.kind,
        p.app_ref,
        p.policy,
        p.created_at,
        p.archived_at
    )
    .execute(db)
    .await?;
    Ok(())
}

pub async fn by_slug(
    db: &mut SqliteConnection,
    slug: &str,
) -> Result<Option<ProjectRow>, sqlx::Error> {
    sqlx::query_as!(
        ProjectRow,
        "SELECT id AS \"id!\", slug, name, kind, app_ref, policy, created_at, archived_at \
         FROM vault_projects WHERE slug = ?",
        slug
    )
    .fetch_optional(db)
    .await
}

pub async fn list(
    db: &mut SqliteConnection,
    include_archived: bool,
) -> Result<Vec<ProjectRow>, sqlx::Error> {
    sqlx::query_as!(
        ProjectRow,
        "SELECT id AS \"id!\", slug, name, kind, app_ref, policy, created_at, archived_at \
         FROM vault_projects WHERE ? OR archived_at IS NULL ORDER BY slug",
        include_archived
    )
    .fetch_all(db)
    .await
}

/// Updates name, app reference and policy; the slug and kind never change.
pub async fn update(db: &mut SqliteConnection, p: &ProjectRow) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "UPDATE vault_projects SET name = ?, app_ref = ?, policy = ? WHERE id = ?",
        p.name,
        p.app_ref,
        p.policy,
        p.id
    )
    .execute(db)
    .await?;
    Ok(())
}

pub async fn archive(db: &mut SqliteConnection, id: &str, now: i64) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "UPDATE vault_projects SET archived_at = ? WHERE id = ? AND archived_at IS NULL",
        now,
        id
    )
    .execute(db)
    .await?;
    Ok(())
}

/// Live (not deleted) keys in the project.
pub async fn live_key_count(
    db: &mut SqliteConnection,
    project_id: &str,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar!(
        "SELECT COUNT(*) FROM vault_keys WHERE project_id = ? AND deleted_at IS NULL",
        project_id
    )
    .fetch_one(db)
    .await
}

pub mod environments {
    use aio_ops_db::sqlx::{self, SqliteConnection};

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct EnvRow {
        pub id: String,
        pub project_id: String,
        pub slug: String,
        pub position: i64,
    }

    pub async fn insert(db: &mut SqliteConnection, e: &EnvRow) -> Result<(), sqlx::Error> {
        sqlx::query!(
            "INSERT INTO vault_environments (id, project_id, slug, position) VALUES (?, ?, ?, ?)",
            e.id,
            e.project_id,
            e.slug,
            e.position
        )
        .execute(db)
        .await?;
        Ok(())
    }

    /// The project's live (not removed) environments, in display order.
    pub async fn list_for(
        db: &mut SqliteConnection,
        project_id: &str,
    ) -> Result<Vec<EnvRow>, sqlx::Error> {
        sqlx::query_as!(
            EnvRow,
            "SELECT id AS \"id!\", project_id, slug, position FROM vault_environments \
             WHERE project_id = ? AND removed_at IS NULL ORDER BY position, slug",
            project_id
        )
        .fetch_all(db)
        .await
    }

    /// The live environment `slug` of the project; a removed one is `None`.
    pub async fn by_slug(
        db: &mut SqliteConnection,
        project_id: &str,
        slug: &str,
    ) -> Result<Option<EnvRow>, sqlx::Error> {
        sqlx::query_as!(
            EnvRow,
            "SELECT id AS \"id!\", project_id, slug, position FROM vault_environments \
             WHERE project_id = ? AND slug = ? AND removed_at IS NULL",
            project_id,
            slug
        )
        .fetch_optional(db)
        .await
    }

    /// The removed environment `slug` of the project, if any (to revive it).
    pub async fn removed_by_slug(
        db: &mut SqliteConnection,
        project_id: &str,
        slug: &str,
    ) -> Result<Option<EnvRow>, sqlx::Error> {
        sqlx::query_as!(
            EnvRow,
            "SELECT id AS \"id!\", project_id, slug, position FROM vault_environments \
             WHERE project_id = ? AND slug = ? AND removed_at IS NOT NULL",
            project_id,
            slug
        )
        .fetch_optional(db)
        .await
    }

    /// The position after the project's last environment (0 for the first).
    pub async fn next_position(
        db: &mut SqliteConnection,
        project_id: &str,
    ) -> Result<i64, sqlx::Error> {
        sqlx::query_scalar!(
            "SELECT COALESCE(MAX(position) + 1, 0) AS \"next!: i64\" \
             FROM vault_environments WHERE project_id = ?",
            project_id
        )
        .fetch_one(db)
        .await
    }

    /// What stops an environment's removal.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Blockers {
        /// Live keys whose current value in the environment is not a
        /// tombstone.
        pub live_values: i64,
        /// `vault_targets` rows.
        pub targets: i64,
    }

    pub async fn blockers(
        db: &mut SqliteConnection,
        env_id: &str,
    ) -> Result<Blockers, sqlx::Error> {
        let live_values = sqlx::query_scalar!(
            "SELECT COUNT(*) FROM vault_values v JOIN vault_keys k ON k.id = v.key_id \
             WHERE v.env_id = ? AND k.deleted_at IS NULL AND v.tombstone = 0 \
             AND v.version = (SELECT MAX(w.version) FROM vault_values w \
                              WHERE w.key_id = v.key_id AND w.env_id = v.env_id)",
            env_id
        )
        .fetch_one(&mut *db)
        .await?;
        let targets = sqlx::query_scalar!(
            "SELECT COUNT(*) FROM vault_targets WHERE env_id = ?",
            env_id
        )
        .fetch_one(&mut *db)
        .await?;
        Ok(Blockers {
            live_values,
            targets,
        })
    }

    /// Marks a live environment removed; its value history stays.
    pub async fn soft_remove(
        db: &mut SqliteConnection,
        id: &str,
        now: i64,
    ) -> Result<(), sqlx::Error> {
        sqlx::query!(
            "UPDATE vault_environments SET removed_at = ? WHERE id = ? AND removed_at IS NULL",
            now,
            id
        )
        .execute(db)
        .await?;
        Ok(())
    }

    /// Brings a removed environment back at `position`.
    pub async fn revive(
        db: &mut SqliteConnection,
        id: &str,
        position: i64,
    ) -> Result<(), sqlx::Error> {
        sqlx::query!(
            "UPDATE vault_environments SET removed_at = NULL, position = ? \
             WHERE id = ? AND removed_at IS NOT NULL",
            position,
            id
        )
        .execute(db)
        .await?;
        Ok(())
    }
}

pub use environments::EnvRow;
