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

    pub async fn list_for(
        db: &mut SqliteConnection,
        project_id: &str,
    ) -> Result<Vec<EnvRow>, sqlx::Error> {
        sqlx::query_as!(
            EnvRow,
            "SELECT id AS \"id!\", project_id, slug, position FROM vault_environments \
             WHERE project_id = ? ORDER BY position, slug",
            project_id
        )
        .fetch_all(db)
        .await
    }

    pub async fn remove(db: &mut SqliteConnection, id: &str) -> Result<(), sqlx::Error> {
        sqlx::query!("DELETE FROM vault_environments WHERE id = ?", id)
            .execute(db)
            .await?;
        Ok(())
    }
}

pub use environments::EnvRow;
