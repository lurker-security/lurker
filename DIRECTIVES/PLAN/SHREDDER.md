# Shredder desktop tab

Status — TODO

## One file, two actions

- [ ] Add **Shredder** beside **File**. Reuse the file picker and drop
  area. Selecting a file starts nothing.
- [ ] Add both actions to the shared catalog. Run them in `lurker-core`
  as the current user, off the UI thread.
  - **Scramble** overwrites the entire file once with random bytes from
    the OS cryptographic generator. Sync and verify the written bytes.
    Keep the file at its original length.
  - **Shred** runs Scramble, then deletes the file directly, bypassing
    Trash. If overwriting, syncing or verification fails, leave the file
    in place and report that its contents may have changed.

## One confirmation

- [ ] Clicking **Scramble** or **Shred** opens one dialog showing the
  path, size, chosen action and a visible 10-second countdown. Include
  the warning “This cannot be undone. Earlier copies may still be
  recoverable on SSDs, in snapshots or in backups.”
- [ ] Start once when the countdown reaches zero or the user clicks
  **Scramble now** or **Shred now**. Cancel, Escape or closing the
  dialog stops the timer and leaves the file untouched.

## Checks

- [ ] Accept one regular file with a single hard link. Reject symlinks,
  directories and devices automatically. Bind the operation to the
  selected file and recheck its identity before writing and deleting.
  Stop if the path now points elsewhere.
- [ ] Test both outcomes on disposable files, every cancellation path,
  timeout versus immediate execution, rejected targets, replacement
  during the countdown and a failed overwrite that prevents deletion.
