"""Compatibility adapters for archived source-round controls only."""

from lurker_lab.common.recipes.native_inputs import NativeInputs as BuildInputs


def source_clean(case, inputs):
    from lurker_lab.build.source_check import source_clean as verify_source
    verify_source(case, inputs)
