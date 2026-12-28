"""
Take anyio's pytest plugin out of the installed anyio, for the ROS 2 CI jobs.

Installing the vouch-protocol wheel brings a newer anyio, and its pytest plugin
needs a newer pytest than the one some ROS 2 distributions ship
(ModuleNotFoundError: _pytest.scope). Nothing in the package uses that plugin,
and pytest loads it before reading ``-p no:anyio``, so its entry point goes and
the distribution's pytest stays.
"""

from importlib import metadata

for dist in metadata.distributions():
    if (dist.metadata['Name'] or '').lower() != 'anyio':
        continue
    for name in dist.files or []:
        if name.name != 'entry_points.txt':
            continue
        path = name.locate()
        kept, skip = [], False
        with open(path, encoding='utf-8') as handle:
            for line in handle.read().splitlines():
                if line.startswith('['):
                    skip = line.strip() == '[pytest11]'
                if not skip:
                    kept.append(line)
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write('\n'.join(kept) + '\n')
        print('removed the pytest plugin entry point from', path)
