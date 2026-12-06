//! Browser pages served by the API router (so both routers carry them): the
//! setup link, and later enrolment and hook pages. They answer with the SPA
//! shell, with a status that depends on the link's token.

use aio_ops_auth::invites::{self, Lookup};
use aio_ops_auth::token::now_unix;
use aio_ops_auth::{enrol, setup};
use aio_ops_web_embed::index_response;
use axum::Router;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{any, get};
use serde::Deserialize;

use crate::AppState;

#[derive(Deserialize)]
struct TokenQuery {
    token: Option<String>,
}

pub(crate) fn page_routes(state: AppState) -> Router {
    Router::new()
        .route("/setup", get(setup_page))
        .route("/enrol", get(enrol_page))
        .route("/invite", get(invite_page))
        // Inbound hooks arrive in a later milestone; until then every hook URL is unknown.
        .route("/hooks/{*rest}", any(super::not_found))
        .with_state(state)
}

/// 200 with a valid `?token=`, otherwise the same shell with 404 (P2).
async fn setup_page(
    State(state): State<AppState>,
    query: Result<Query<TokenQuery>, QueryRejection>,
) -> Response {
    let token = query.ok().and_then(|Query(q)| q.token).unwrap_or_default();
    let now = now_unix(&*state.clock);
    // A database fault is logged and answers like a closed page (404), so the
    // page never reveals more than a wrong token does.
    let open = match state.db.acquire().await {
        Ok(mut c) => match setup::check_token(&mut c, &token, now).await {
            Ok(open) => open,
            Err(e) => {
                tracing::error!(error = %e, "cannot check the setup token");
                false
            }
        },
        Err(e) => {
            tracing::error!(error = %e, "cannot get a database connection");
            false
        }
    };
    index_response(if open {
        StatusCode::OK
    } else {
        StatusCode::NOT_FOUND
    })
}

/// 200 with a valid enrolment `?token=`, otherwise the same shell with 404 (P2).
async fn enrol_page(
    State(state): State<AppState>,
    query: Result<Query<TokenQuery>, QueryRejection>,
) -> Response {
    let token = query.ok().and_then(|Query(q)| q.token).unwrap_or_default();
    let now = now_unix(&*state.clock);
    let open = match state.db.acquire().await {
        Ok(mut c) => match enrol::check(&mut c, &token, now).await {
            Ok(found) => found.is_some(),
            Err(e) => {
                tracing::error!(error = %e, "cannot check the enrolment token");
                false
            }
        },
        Err(e) => {
            tracing::error!(error = %e, "cannot get a database connection");
            false
        }
    };
    index_response(if open {
        StatusCode::OK
    } else {
        StatusCode::NOT_FOUND
    })
}

/// 200 for a live or expired invite `?token=` (the page shows which), otherwise
/// the same shell with 404 (C2).
async fn invite_page(
    State(state): State<AppState>,
    query: Result<Query<TokenQuery>, QueryRejection>,
) -> Response {
    let token = query.ok().and_then(|Query(q)| q.token).unwrap_or_default();
    let now = now_unix(&*state.clock);
    let known = match state.db.acquire().await {
        Ok(mut c) => match invites::lookup(&mut c, &token, now).await {
            Ok(found) => !matches!(found, Lookup::Unknown),
            Err(e) => {
                tracing::error!(error = %e, "cannot check the invite token");
                false
            }
        },
        Err(e) => {
            tracing::error!(error = %e, "cannot get a database connection");
            false
        }
    };
    index_response(if known {
        StatusCode::OK
    } else {
        StatusCode::NOT_FOUND
    })
}
