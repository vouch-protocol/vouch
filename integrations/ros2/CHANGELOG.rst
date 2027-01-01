^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
Changelog for package vouch_ros2
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Forthcoming
-----------
* Each action field has one name, in camelCase: ``actionId``, ``task``, ``forceN``, ``speedMps``, ``nearHumans``, ``zone`` and ``timeHm``. A field sent under its old snake_case name, such as ``speed_mps``, is refused with the name to use. The allowed action passed on to the actuators uses the same camelCase names
* A request is refused if it, its grant or its status list runs out while the gate is still checking it
* A safety scope the gate cannot read in full, such as one with a misspelt limit, is now refused
* A request that says nothing about ``nearHumans`` is checked as if a person were near
* Add a quality declaration, the ament linter tests and a license file
* Add steps for installing from source with rosdep. ``rosdep install`` now runs without extra flags
* The package website is now https://vouch-protocol.org
* On Windows, only one gate can use a replay store file at a time, the same as on Linux
* On Windows, only the user who runs the gate can change its replay store file. A store file that other users can change is refused, and the message says how to fix it
* The gate now checks the replay store's folder before it uses it. It does not start if other users can create or delete files there, and the message says how to fix it. A folder the gate creates is for its user alone
* Add ``vouch_ros2.standing``: a robot's pose that counts only while it is fresh, emergency stops kept once each while in date, and the newest signed status list for each id
* The ``/cmd_vel`` example reads the robot's pose and refuses every command until a fresh one arrives
* The ``/cmd_vel`` example and the Gemini Robotics-ER 2 bridge keep each stop once, and never let an older status list replace a newer one
* The Gemini Robotics-ER 2 bridge takes the robot's position from its live pose, and refuses every call that moves the robot until a fresh pose arrives
* A pose counts by its own time stamp, and only in the work area's frame (``poseFrame``)
* A status list is kept only from the issuer whose grant points at it, and never when it is dated ahead of the robot's clock
* The signed peer topic example keeps its replay store in a file under the ROS home folder by default
* Build and test on arm64 and Windows, as well as amd64
* Say in the README how versions and deprecation work
* The quality declaration now claims Quality Level 3
* Contributors: Ramprasad Gaddam

2.3.0 (2026-12-04)
------------------
* The gate accepts only signed action requests from planners it trusts
* An operator can let a planner drive a robot with a short grant that can only narrow what the robot allows
* A captured request cannot be used again, also after a restart
* The black box continues one chain across restarts
* Add ``vouch_gate_selftest``, which sends test requests to a running gate
* Build and test on ROS 2 Jazzy and Humble
* Contributors: Ramprasad Gaddam

2.1.0 (2026-08-07)
------------------
* First version: a gate between a planner and a robot's actuators that checks each action against a physical safety scope
* Sign a record of the planner model on startup
* Record every allow and deny decision in a tamper-evident black box
* Contributors: Ramprasad Gaddam
