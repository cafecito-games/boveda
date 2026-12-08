// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import Foundation

/// Tracks background cache revalidation tasks so callers get immediate cache-first returns while
/// tests and lifecycle hooks can await pending revalidations deterministically.
internal actor RevalidationTracker {
    private var nextID: UInt64 = 0
    private var activeTasks: [UInt64: Task<Void, Never>] = [:]

    func schedule(_ operation: @escaping @Sendable () async -> Void) {
        nextID &+= 1
        let taskID = nextID
        let task = Task {
            await operation()
            self.remove(taskID: taskID)
        }
        activeTasks[taskID] = task
    }

    func waitForAll() async {
        while !activeTasks.isEmpty {
            let tasks = Array(activeTasks.values)
            for task in tasks {
                await task.value
            }
        }
    }

    func cancelAll() {
        for task in activeTasks.values {
            task.cancel()
        }
        activeTasks.removeAll()
    }

    private func remove(taskID: UInt64) {
        activeTasks.removeValue(forKey: taskID)
    }
}
