use std::cell::RefCell;
use std::thread::available_parallelism;

use rayon::iter::{
    IndexedParallelIterator as _, IntoParallelRefIterator as _, ParallelIterator as _,
};
use rayon::{ThreadPool, ThreadPoolBuilder};

use crate::scan::{MaterializationOff, utility_disk_io_for_this_thread};

const MAX_UNIT_WORKERS: usize = 8;

thread_local! {
    static POOL_THREAD_POLICY: RefCell<Option<MaterializationOff>> = const { RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    static WORKERS_OVERRIDE: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn with_unit_workers<T>(workers: usize, run: impl FnOnce() -> T) -> T {
    struct Restore(Option<usize>);
    impl Drop for Restore {
        fn drop(&mut self) {
            WORKERS_OVERRIDE.with(|cell| cell.set(self.0));
        }
    }
    let _restore: Restore = Restore(WORKERS_OVERRIDE.with(|cell| cell.replace(Some(workers))));
    run()
}

pub(crate) fn unit_workers() -> usize {
    #[cfg(test)]
    if let Some(workers) = WORKERS_OVERRIDE.with(std::cell::Cell::get) {
        return workers.max(1);
    }
    available_parallelism().map_or(1, |count| count.get().min(MAX_UNIT_WORKERS))
}

pub(crate) struct UnitPool {
    pool: Option<ThreadPool>,
}

impl UnitPool {
    pub(crate) fn new(units: usize) -> Self {
        let workers: usize = unit_workers().min(units);
        let pool: Option<ThreadPool> = (workers > 1)
            .then(|| {
                ThreadPoolBuilder::new()
                    .num_threads(workers)
                    .thread_name(|index| format!("svalnir-unit-{index}"))
                    .start_handler(|_| {
                        let _utility: bool = utility_disk_io_for_this_thread();
                        POOL_THREAD_POLICY.with(|guard| {
                            *guard.borrow_mut() = Some(MaterializationOff::for_this_thread());
                        });
                    })
                    .build()
                    .ok()
            })
            .flatten();
        Self { pool }
    }

    pub(crate) fn workers(&self) -> usize {
        self.pool
            .as_ref()
            .map_or(1, ThreadPool::current_num_threads)
    }

    pub(crate) fn run<T, R, F>(&self, items: &[T], work: F) -> Vec<R>
    where
        T: Sync,
        R: Send,
        F: Fn(usize, &T) -> R + Sync + Send,
    {
        match &self.pool {
            Some(pool) if items.len() > 1 => pool.install(|| {
                items
                    .par_iter()
                    .enumerate()
                    .map(|(index, item)| work(index, item))
                    .collect()
            }),
            _ => items
                .iter()
                .enumerate()
                .map(|(index, item)| work(index, item))
                .collect(),
        }
    }
}
