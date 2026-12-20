"""Fixed R01 SQL workload; the caller must admit its generated mounted file."""

def sqlite_profile_actions(phase):
    if phase not in ('write', 'append', 'verify'):
        raise ValueError('unknown SQLite profile phase')
    actions = ['main-database-only', 'original-schema', 'wal-mode', 'synchronous-full', 'begin']
    if phase == 'write': actions.append('create-profile')
    actions.append('initial-rows')
    if phase != 'verify': actions.append('insert-first' if phase == 'write' else 'insert-second')
    return (*actions, 'commit', 'ordered-rows', 'integrity-check', 'connection-closed')


def run_sqlite_profile(connection, phase, *, check=None, publish=None):
    """Own and close one idle connection; never open a database or repair data."""
    import sqlite3
    planned = sqlite_profile_actions(phase)
    if (type(connection) is not sqlite3.Connection or connection.in_transaction
            or check is not None and not callable(check) or publish is not None and not callable(publish)):
        raise ValueError('SQLite profile requires one new idle native connection and a fixed phase')
    create = 'CREATE TABLE profile (id INTEGER PRIMARY KEY, value TEXT NOT NULL)'
    first, both = [(1, 'first')], [(1, 'first'), (2, 'second')]
    result = {'schema': 1, 'scope': 'sqlite-profile-workload', 'phase': phase,
              'product_qualification': False, 'status': 'RUNNING', 'actions': [],
              'first_failure': None, 'connection_closed': False, 'shutdown': None}

    def action(name, operation):
        entry = {'id': name, 'status': 'RUNNING'}
        shutdown = name == 'connection-closed' and result['first_failure'] is not None
        if shutdown:
            result['shutdown'] = entry
        else:
            if name != planned[len(result['actions'])]:
                raise ValueError('SQLite profile action changed its fixed order')
            result['actions'].append(entry)
        try:
            if publish is not None and name != 'connection-closed': publish(result)
            if check is not None and name != 'connection-closed': entry['mount_before'] = check()
            value = operation()
            if value is False:
                raise ValueError('SQLite profile observation differs from its fixed expectation')
            if check is not None and name != 'connection-closed': entry['mount_after'] = check()
            entry.update(status='PASS', observation=value)
            if publish is not None: publish(result)
            return value
        except Exception as error:
            entry.update(status='FAIL', error_type=type(error).__name__)
            if isinstance(error, sqlite3.Error):
                entry['sqlite_error'] = getattr(error, 'sqlite_errorname', None)
            if result['first_failure'] is None:
                result['first_failure'] = name
            result['status'] = 'FAIL'
            if publish is not None:
                try: publish(result)
                except Exception as recording_error:
                    result['journal_error_type'] = type(recording_error).__name__
            raise

    def rows(expected):
        observed = connection.execute('SELECT id, value FROM profile ORDER BY id LIMIT 3').fetchall()
        return observed == expected

    try:
        action('main-database-only', lambda: [row[1] for row in connection.execute('PRAGMA database_list')] == ['main'])
        expected_schema = [] if phase == 'write' else [('table', 'profile', 'profile', create)]
        action('original-schema', lambda: connection.execute(
            'SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name LIMIT 3').fetchall() == expected_schema)
        action('wal-mode', lambda: connection.execute(
            'PRAGMA journal_mode=WAL' if phase == 'write' else 'PRAGMA journal_mode').fetchone() == ('wal',))
        def full_sync():
            connection.execute('PRAGMA synchronous=FULL')
            return connection.execute('PRAGMA synchronous').fetchone() == (2,)
        action('synchronous-full', full_sync)
        action('begin', lambda: connection.execute('BEGIN' if phase == 'verify' else 'BEGIN IMMEDIATE') and True)
        if phase == 'write':
            action('create-profile', lambda: connection.execute(create) and True)
        action('initial-rows', lambda: rows([] if phase == 'write' else first if phase == 'append' else both))
        if phase != 'verify':
            action('insert-first' if phase == 'write' else 'insert-second', lambda: connection.execute(
                'INSERT INTO profile (id, value) VALUES (?, ?)', first[0] if phase == 'write' else both[1]) and True)
        action('commit', lambda: connection.execute('COMMIT') and not connection.in_transaction)
        action('ordered-rows', lambda: rows(first if phase == 'write' else both))
        action('integrity-check', lambda: connection.execute('PRAGMA integrity_check').fetchmany(2) == [('ok',)])
    except Exception:
        # Keep the original failed SQL observation. Closing this connection is
        # ordinary application shutdown, not a repair, retry, or passing phase.
        pass
    finally:
        def close():
            connection.close()
            try:
                connection.execute('SELECT 1')
            except sqlite3.ProgrammingError:
                result['connection_closed'] = True
                return True
            raise ValueError('SQLite connection remained usable after normal close')
        try:
            action('connection-closed', close)
        except Exception:
            pass
    if result['first_failure'] is None:
        result['status'] = 'PASS'
    return result
