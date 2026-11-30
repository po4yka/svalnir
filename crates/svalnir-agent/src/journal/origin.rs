//! The origin of an operation: the client role and the declared client
//! name of the principal of the apply request that admitted it
//! (`docs/ACTION_CONTRACTS.md` section 3).
//!
//! The consumption record of the plan has the principal; the operation
//! row has a copy of the role and of the name for the filter of the
//! history. The name is a label that the client gives. It is not an
//! identity, and no decision reads it.

use rusqlite::{Connection, OptionalExtension};
use svalnir_core::action::{ClientName, ClientRole, Operation, Principal};
use svalnir_core::id::OperationId;

use super::error::OperationJournalError;
use super::{OperationJournal, row};

/// The origin of an operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationOrigin {
    /// The client role of the principal of the apply request.
    pub role: ClientRole,
    /// The declared client name, only for the role
    /// [`ClientRole::CodingAgent`]. A label, not an identity.
    pub client_name: Option<ClientName>,
}

impl OperationOrigin {
    /// The origin of a request of `principal`.
    #[must_use]
    pub fn of(principal: &Principal) -> Self {
        Self {
            role: principal.role.clone(),
            client_name: principal.client_name.clone(),
        }
    }
}

/// Reads the origin columns of one operation row.
pub(super) fn read_origin(
    role: &str,
    name: Option<String>,
) -> Result<OperationOrigin, OperationJournalError> {
    // A role that this build does not know stays as its text: the
    // history shows it and does not fail.
    let role: ClientRole = ClientRole::from_wire(role);
    let client_name: Option<ClientName> = name
        .map(|name| ClientName::new(&name))
        .transpose()
        .map_err(|_| OperationJournalError::row("operation", "client_name"))?;
    Ok(OperationOrigin { role, client_name })
}

impl OperationJournal {
    /// The origin of an operation. `None` when the journal has no such
    /// operation.
    ///
    /// # Errors
    ///
    /// Returns a decode error for a stored value that this build does not
    /// know, or a storage error.
    pub fn operation_origin(
        &self,
        operation_id: &OperationId,
    ) -> Result<Option<OperationOrigin>, OperationJournalError> {
        let stored: Option<(String, Option<String>)> = self
            .connection
            .query_row(
                "SELECT client_role, client_name FROM operation WHERE operation_id = ?1",
                [operation_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        stored
            .map(|(role, name)| read_origin(&role, name))
            .transpose()
    }

    /// Reads the newest operations with their origin, the newest first,
    /// settled or not. With `role`, only the operations of that client
    /// role: the filter applies before the limit, so the result has the
    /// newest `limit` operations of that role. This is the read of a
    /// history query; it changes nothing.
    ///
    /// # Errors
    ///
    /// Returns a storage error, or the error of a record that this build
    /// cannot decode.
    pub fn recent_operations_with_origin(
        &self,
        limit: usize,
        role: Option<&ClientRole>,
    ) -> Result<Vec<(Operation, OperationOrigin)>, OperationJournalError> {
        let transaction = self.read_transaction()?;
        let limit: i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows: Vec<(i64, String, Option<String>)> =
            select_recent(&transaction, limit, role.map(ClientRole::as_str))?;
        let mut operations: Vec<(Operation, OperationOrigin)> = Vec::with_capacity(rows.len());
        for (seq, role, name) in rows {
            operations.push((
                row::load_operation(&transaction, seq)?,
                read_origin(&role, name)?,
            ));
        }
        Ok(operations)
    }
}

fn select_recent(
    connection: &Connection,
    limit: i64,
    role: Option<&str>,
) -> Result<Vec<(i64, String, Option<String>)>, OperationJournalError> {
    // One statement for each case, so that the filter of a role uses the
    // index `operation_by_client_role`.
    let mut statement = connection.prepare(match role {
        Some(_) => {
            "SELECT seq, client_role, client_name FROM operation \
             WHERE client_role = ?2 ORDER BY seq DESC LIMIT ?1"
        }
        None => "SELECT seq, client_role, client_name FROM operation ORDER BY seq DESC LIMIT ?1",
    })?;
    let read = |row: &rusqlite::Row<'_>| Ok((row.get(0)?, row.get(1)?, row.get(2)?));
    let rows = match role {
        Some(role) => statement.query_map(rusqlite::params![limit, role], read)?,
        None => statement.query_map(rusqlite::params![limit], read)?,
    };
    let mut found: Vec<(i64, String, Option<String>)> = Vec::new();
    for row in rows {
        found.push(row?);
    }
    Ok(found)
}
