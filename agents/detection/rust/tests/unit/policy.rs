use super::*;

#[test]
fn only_accepted_assignments_notify_the_worker() {
    let mut updates = subscribe();
    let id = "CVE-2024-0582".to_owned();
    apply_policy(VpPolicy {
        packages: vec![id.clone()],
        modes: [(id.clone(), Mode::Monitor)].into(),
    })
    .unwrap();
    assert!(updates.has_changed().unwrap());
    assert_eq!(updates.borrow_and_update().modes[&id], Mode::Monitor);
    assert!(apply_policy(VpPolicy {
        packages: vec![],
        modes: [(id.clone(), Mode::Enforce)].into(),
    })
    .is_err());
    assert!(!updates.has_changed().unwrap());
    assert_eq!(current_policy().packages, [id]);
    apply_policy(VpPolicy::default()).unwrap();
    assert!(updates.has_changed().unwrap());
    assert!(updates.borrow().packages.is_empty());
}
