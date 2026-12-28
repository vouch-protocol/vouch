This document is a declaration of software quality for the `vouch_ros2` package, based on the guidelines in [REP-2004](https://www.ros.org/reps/rep-2004.html).

# `vouch_ros2` Quality Declaration

The package `vouch_ros2` claims to be in the **Quality Level 3** category.

The sections below follow the numbering of REP-2004 and say how each point is met, including points that only the higher levels require. It does not claim Level 2: we have not checked the tests against the feature documentation item by item, or judged each dependency against Level 2.

No list of Level 3 packages or other peer review includes this package.

## Version Policy [1]

### Version Scheme [1.i]

`vouch_ros2` uses semantic versioning, three numbers, MAJOR.MINOR.PATCH:

- **Patch:** fixes, hardening, clearer messages and documentation. This includes making a check do what was already documented.
- **Minor:** something new you can use, such as a parameter, a launch argument or a command. What you already use keeps working.
- **Major:** a breaking change.

The repository-wide rules are in [`docs/RELEASING.md`](https://github.com/vouch-protocol/vouch/blob/main/docs/RELEASING.md). Changes are listed in [`CHANGELOG.rst`](CHANGELOG.rst).

### Version Stability [1.ii]

The version is 2.3.0, which is above 1.0.0.

### Public API Declaration [1.iii]

The public API is:

- the names in `__all__` in `vouch_ros2/__init__.py`;
- the ROS parameters, topics and message payloads described in the [README](README.md);
- the launch arguments of `vouch_action_gate.launch.py`;
- the `vouch_action_gate` and `vouch_gate_selftest` commands.

### API Stability Policy [1.iv]

A change is breaking when you have to change your own code, configuration or files to keep working. For this package that means:

- removing or renaming anything in the public API above, including a parameter, a launch argument, a command or one of its options;
- changing a default topic name, or the default or meaning of a parameter;
- removing, renaming or changing the meaning of a field in a published message, or of a documented denial reason;
- a new required field in a request or a grant;
- a gate that can no longer read the black box or replay store an earlier version wrote.

Refusing something the documentation already said would be refused is a fix, even if an earlier version let it through.

Deprecation: something that is going away keeps working for at least one minor release, with a warning in the log and a line in the changelog that says what to use instead. It is removed only in a major release. A security fix that cannot wait is the one exception, and the changelog says so.

### ABI Stability Policy [1.v]

The package is pure Python and has no ABI.

### API Stability within a Released ROS Distribution [1.vi]

The package is not yet released into a ROS distribution. Once it is, the public API will not be broken within that distribution: only patch and minor versions go into it.

## Change Control Process [2]

### Change Requests [2.i]

Changes are made through GitHub pull requests, as described in [`CONTRIBUTING.md`](https://github.com/vouch-protocol/vouch/blob/main/CONTRIBUTING.md). A branch rule on `main` requires a pull request with passing checks. The one exception is the project's deploy key, which automated jobs use to commit generated website files and data.

### Contributor Origin [2.ii]

Every commit needs a [Developer Certificate of Origin](https://developercertificate.org/) sign-off. A CI check verifies it on pull requests.

### Peer Review Policy [2.iii]

An approving review from a second person is not required yet. The project has one maintainer.

### Continuous Integration [2.iv]

[`.github/workflows/ros2.yml`](https://github.com/vouch-protocol/vouch/blob/main/.github/workflows/ros2.yml) runs on pull requests and on `main` when the package, its tests outside the package, the robotics profile it uses, the workflow or its scripts change. A pull request that only changes Markdown files does not start it.

### Documentation Policy [2.v]

A change in behaviour comes with its documentation in the same pull request.

## Documentation [3]

### Feature Documentation [3.i]

The features are documented in the [README](README.md).

### Public API Documentation [3.ii]

Parameters, topics and payloads are documented in the [README](README.md). The Python API is documented in docstrings, and CI builds the API reference from them with [rosdoc2](https://github.com/ros-infrastructure/rosdoc2). The reference is not hosted until the package is released into a ROS distribution.

### License [3.iii]

The license is Apache-2.0. It is declared in [`package.xml`](package.xml) and the full text is in [`LICENSE`](LICENSE).

### Copyright Statements [3.iv]

Each Python source file carries a copyright statement and the Apache-2.0 header. `ament_copyright` checks this in CI.

The authors are named in the Contributors lines of [`CHANGELOG.rst`](CHANGELOG.rst) and in the git history.

## Testing [4]

### Feature Testing [4.i]

- [`tests/test_ros2_action_gate.py`](https://github.com/vouch-protocol/vouch/blob/main/tests/test_ros2_action_gate.py) tests the gate logic without ROS.
- [`test/test_gate_graph.py`](test/test_gate_graph.py) runs the gate and a test planner as two nodes on a ROS graph.
- [`test/test_replaystore.py`](test/test_replaystore.py) tests the file that remembers accepted requests.
- [`test/test_owner_only.py`](test/test_owner_only.py) checks that only its owner can change that file. On Windows it reads the file's real access list.
- The CI job also starts the gate with `ros2 launch` and drives it from a separate process.

### Public API Testing [4.ii]

The tests above cover signed requests, operator grants, scope checks, parameters, launch and the black box. We have not checked them name by name against the public API.

### Coverage [4.iii]

CI measures line coverage with pytest-cov on every run and prints it in the job summary. It was 84% on the first run with this measure. No minimum is enforced yet.

### Performance [4.iv]

There are no performance tests.

### Linters and Static Analysis [4.v]

`colcon test` runs `ament_copyright`, `ament_flake8` and `ament_pep257`.

## Dependencies [5]

### Direct Runtime ROS Dependencies [5.i]

`rclpy`, `std_msgs`, `launch`, `launch_ros` and `ament_index_python`. Each is part of ROS 2 and publishes its own quality information in its repository.

### Optional Direct Runtime ROS Dependencies [5.ii]

None.

### Direct Runtime non-ROS Dependencies [5.iii]

- **`python3-yaml`**: installed through rosdep. It declares no REP-2004 quality level.
- **[`vouch-protocol`](https://pypi.org/project/vouch-protocol/)** (4.0.0 or newer): installed with pip. It is developed in the same repository as this package and has the same license, version rules and [security policy](https://github.com/vouch-protocol/vouch/blob/main/SECURITY.md). It has its own tests in CI. It declares no REP-2004 quality level, so treat it as Level 4.

## Platform Support [6]

CI builds and tests the package on the [REP-2000](https://www.ros.org/reps/rep-2000.html) tier 1 platforms of Jazzy and Humble:

| Platform | Jazzy | Humble | How |
| --- | --- | --- | --- |
| Ubuntu amd64 | 24.04 | 22.04 | official `ros` container |
| Ubuntu arm64 | 24.04 | 22.04 | official `ros` container |
| Windows amd64 | yes | yes | official release archive and pixi |

REP-2000 names Windows 10 with Visual Studio 2019. The Windows jobs run on GitHub's Windows Server 2022 runners, because no Windows 10 runner is hosted.

The package is pure Python. It needs the `vouch-protocol` wheel, which is published for Linux (x86_64, aarch64, armv7), macOS and Windows (x86_64).

## Security [7]

### Vulnerability Disclosure Policy [7.i]

Report vulnerabilities privately, as described in the repository's [security policy](https://github.com/vouch-protocol/vouch/blob/main/SECURITY.md). Please do not open a public issue. The policy sets the response schedule: acknowledgment within 48 hours, an initial assessment within a week and a fix timeline within two weeks.
