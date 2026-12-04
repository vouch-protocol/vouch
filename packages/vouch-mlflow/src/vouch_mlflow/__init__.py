"""vouch-mlflow is retired.

Its code now ships in the main package: install ``vouch-protocol[mlflow]``
and import from vouch.integrations.mlflow. This last release contains no code.
"""

raise ImportError(
    'vouch-mlflow is retired: pip install "vouch-protocol[mlflow]" and import from '
    "vouch.integrations.mlflow"
)
