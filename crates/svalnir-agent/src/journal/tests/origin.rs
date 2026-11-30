//! The origin of an operation: the principal of the apply that admitted
//! it.

use svalnir_core::action::{ClientName, ClientRole, Durability, Journal as _, Principal};

use super::super::OperationOrigin;
use super::{Fixture, approval, file_plan, new_operation, operation_id, principal};

fn coding_agent() -> Principal {
    Principal {
        role: ClientRole::CodingAgent,
        client_name: Some(ClientName::new("claude-code").unwrap()),
        ..principal()
    }
}

#[test]
fn the_origin_of_an_operation_is_the_principal_of_its_apply() {
    let fixture = Fixture::new();
    let mut journal = fixture.open();
    // The plans have the principal of the command line; the second apply
    // came from a coding agent.
    for (index, applicant) in [principal(), coding_agent(), principal()]
        .iter()
        .enumerate()
    {
        let plan = file_plan(&format!("plan_{index}"), 1);
        let operation = new_operation(
            &plan,
            &format!("operation_{index}"),
            "epoch_1",
            Durability::Durable,
        );
        journal.record_plan(&plan).unwrap();
        journal
            .admit(&approval(&plan), applicant, &operation)
            .unwrap();
    }
    let coding = OperationOrigin {
        role: ClientRole::CodingAgent,
        client_name: Some(ClientName::new("claude-code").unwrap()),
    };
    assert_eq!(
        journal
            .operation_origin(&operation_id("operation_1"))
            .unwrap(),
        Some(coding.clone())
    );
    assert_eq!(
        journal
            .operation_origin(&operation_id("operation_0"))
            .unwrap(),
        Some(OperationOrigin::of(&principal()))
    );
    assert_eq!(
        journal.operation_origin(&operation_id("missing")).unwrap(),
        None
    );

    let ids = |rows: Vec<(svalnir_core::action::Operation, OperationOrigin)>| {
        rows.iter()
            .map(|(operation, _)| operation.operation_id().as_str().to_owned())
            .collect::<Vec<String>>()
    };
    // The newest first, each origin with its operation.
    let all = journal.recent_operations_with_origin(10, None).unwrap();
    assert_eq!(all[1].1, coding);
    assert_eq!(ids(all), ["operation_2", "operation_1", "operation_0"]);
    // The filter applies before the limit: the one coding-agent operation
    // is not the newest.
    assert_eq!(
        ids(journal
            .recent_operations_with_origin(1, Some(&ClientRole::CodingAgent))
            .unwrap()),
        ["operation_1"]
    );
    assert_eq!(
        ids(journal
            .recent_operations_with_origin(5, Some(&ClientRole::Cli))
            .unwrap()),
        ["operation_2", "operation_0"]
    );
    assert_eq!(
        journal
            .recent_operations_with_origin(5, Some(&ClientRole::Gui))
            .unwrap()
            .len(),
        0
    );
}

#[test]
fn a_repeated_apply_with_a_different_declared_name_finds_the_same_operation() {
    let fixture = Fixture::new();
    let mut journal = fixture.open();
    let plan = file_plan("plan_1", 1);
    let operation = new_operation(&plan, "operation_1", "epoch_1", Durability::Durable);
    journal.record_plan(&plan).unwrap();
    journal
        .admit(&approval(&plan), &coding_agent(), &operation)
        .unwrap();
    // The name is a label: a second apply with another name, or with no
    // name, is the same requester and finds the operation.
    let unnamed = Principal {
        client_name: None,
        ..coding_agent()
    };
    let renamed = Principal {
        client_name: Some(ClientName::new("other").unwrap()),
        ..coding_agent()
    };
    for applicant in [unnamed, renamed] {
        let found = journal
            .earlier_operation(&approval(&plan), &applicant)
            .unwrap()
            .unwrap();
        assert_eq!(found.operation_id(), operation.operation_id());
    }
    // A different role is a different requester.
    assert!(
        journal
            .earlier_operation(&approval(&plan), &principal())
            .is_err()
    );
}
