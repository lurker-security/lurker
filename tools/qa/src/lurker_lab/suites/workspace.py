"""Compatibility adapters for archived source-round controls only."""

from lurker_lab.common.recipes.native_inputs import NativeInputs as BuildInputs


def source_clean(case, inputs):
    from lurker_lab.build.source_check import source_clean as verify_source
    verify_source(case, inputs)



def workspace_check(case, inputs):
    from lurker_lab.build.source_controls import workspace_check as run
    return run(case, inputs)


def workspace_tests(case, inputs):
    from lurker_lab.build.source_controls import workspace_tests as run
    return run(case, inputs)


def script_tests(case, inputs):
    from lurker_lab.build.source_controls import script_tests as run
    return run(case, inputs)
