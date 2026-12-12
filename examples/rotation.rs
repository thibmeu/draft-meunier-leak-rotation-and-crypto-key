// One key shared by eight callers. The mutex models a database transaction.
use std::sync::{Barrier, Mutex};
use std::thread;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Outcome {
    Rotated,
    Enrolled,
}

fn race(key: &Mutex<Option<Outcome>>) -> usize {
    let start = Barrier::new(8);
    thread::scope(|scope| {
        let callers: Vec<_> = (0..8)
            .map(|i| {
                let operation = if i % 2 == 0 {
                    Outcome::Rotated
                } else {
                    Outcome::Enrolled
                };
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    let mut outcome = key.lock().unwrap();
                    if outcome.is_some() {
                        return false;
                    }
                    // Store the replacement hash or directory association here.
                    // Ordinary API access can overlap independently of this check.
                    *outcome = Some(operation);
                    true
                })
            })
            .collect();
        callers
            .into_iter()
            .map(|t| t.join().unwrap() as usize)
            .sum()
    })
}

fn main() {
    let key = Mutex::new(None);
    assert_eq!(race(&key), 1);
    let winner = *key.lock().unwrap();
    // A lost response does not restore permission to rotate or enroll.
    assert_eq!(race(&key), 0);
    assert_eq!(*key.lock().unwrap(), winner);
    println!("One winner ({:?}), no successful retries", winner.unwrap());
}
