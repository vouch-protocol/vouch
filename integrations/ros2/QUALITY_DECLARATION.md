This document is a declaration of software quality for the `vouch_ros2` package, based on the guidelines in [REP-2004](https://www.ros.org/reps/rep-2004.html).

# `vouch_ros2` Quality Declaration

The package `vouch_ros2` claims to be in the **Quality Level 4** category.

Level 4 is the REP-2004 default. The package already meets several requirements of higher levels, listed below. One thing keeps it from Level 3: the repository does not require a pull request before a change reaches `main`. Changes are made through pull requests, but nothing enforces it yet. To claim Level 3, the repository needs a branch rule that requires a pull request with passing checks.

## Version Policy [1]

### Version Scheme [1.i]

`vouch_ros2` uses three numbers, MAJOR.MINOR.PATCH. The rules for moving each one are in [`docs/RELEASING.md`](https://github.com/vouch-protocol/vouch/blob/main/docs/RELEASING.md). Changes are listed in [`CHANGELOG.rst`](CHANGELOG.rst).

### Version Stability [1.ii]

The version is 2.3.0, which is above 1.0.0.

### Public API Declaration [1.iii]

The public API is:

- the names in `__all__` in `vouch_ros2/__init__.py`;
- the ROS parameters, topics and message payloads described in the [README](README.md);
- the launch arguments of `vouch_action_gate.launch.py`;
- the `vouch_action_gate` and `vouch_gate_selftest` commands.

### API Stability Policy [1.iv]

A change that makes users change their code or files needs a new major version.

### ABI Stability Policy [1.v]

The package is pure Python and has no ABI.

### API Stability within a Released ROS Distribution [1.vi]

The package is not yet released into a ROS distribution. Once it is, the public API will not be broken within that distribution.

## Change Control Process [2]

### Change Requests [2.i]

Changes are made through GitHub pull requests, as described in [`CONTRIBUTING.md`](https://github.com/vouch-protocol/vouch/blob/main/CONTRIBUTING.md). The repository does not yet enforce this.

### Contributor Origin [2.ii]

Every commit needs a [Developer Certificate of Origin](https://developercertificate.org/) sign-off. A CI check verifies it on pull requests.

### Peer Review Policy [2.iii]

An approving review from a second person is not required yet. The project has one maintainer.

### Continuous Integration [2.iv]

[`.github/workflows/ros2.yml`](https://github.com/vouch-protocol/vouch/blob/main/.github/workflows/ros2.yml) runs on pull requests and on `main` when the package, its tests outside the package, the robotics profile it uses or the workflow itself changes. A pull request that only changes Markdown files does not start it.

### Documentation Policy [2.v]

A change in behaviour comes with its documentation in the same pull request.

## Documentation [3]

### Feature Documentation [3.i]

The features are documented in the [README](README.md).

### Public API Documentation [3.ii]

Parameters, topics and payloads are documented in the [README](README.md). The Python API is documented in docstrings. There is no separately hosted API reference.

### License [3.iii]

The license is Apache-2.0. It is declared in [`package.xml`](package.xml) and the full text is in [`LICENSE`](LICENSE).

### Copyright Statements [3.iv]

Each Python source file carries a copyright statement and the Apache-2.0 header. `ament_copyright` checks this in CI.

## Testing [4]

### Feature Testing [4.i]

- [`tests/test_ros2_action_gate.py`](https://github.com/vouch-protocol/vouch/blob/main/tests/test_ros2_action_gate.py) tests the gate logic without ROS.
- [`test/test_gate_graph.py`](test/test_gate_graph.py) runs the gate and a test planner as two nodes on a ROS graph.
- The CI job also starts the gate with `ros2 launch` and drives it from a separate process.

### Public API Testing [4.ii]

The tests above cover signed requests, operator grants, scope checks, parameters, launch and the black box. We have not checked them name by name against the public API.

### Coverage [4.iii]

Line coverage is not tracked for this package.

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

The package is pure Python. It runs where `rclpy` runs and where `vouch-protocol` has a wheel. `vouch-protocol` publishes wheels for Linux on x86_64, aarch64 and armv7, macOS and Windows on x86_64.

CI tests ROS 2 Jazzy on Ubuntu 24.04 and ROS 2 Humble on Ubuntu 22.04, both on amd64.

## Security [7]

### Vulnerability Disclosure Policy [7.i]

Report vulnerabilities privately, as described in the repository's [security policy](https://github.com/vouch-protocol/vouch/blob/main/SECURITY.md). Please do not open a public issue.
