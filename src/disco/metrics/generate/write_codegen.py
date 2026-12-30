from .types import *
from pathlib import Path
from typing import TextIO
import os
import re

def camel2snake(str):
    return re.sub(r'(?<!^)(?=[A-Z])', '_', str).upper()

def _write_off_enum(f: TextIO, metrics: List[Metric], prefix: str, start_expr: str = None, end_name: str = None):
    """Write an anonymous enum defining all _OFF values for a list of metrics."""
    if not metrics and not end_name:
        return
    f.write('enum {\n')

    first = True
    for metric in metrics:
        full_name = camel2snake(metric.name)
        off_name = f'FD_METRICS_{metric.type.name.upper()}_{prefix.upper()}_{full_name}_OFF'

        if first and start_expr:
            f.write(f'  {off_name} = {start_expr},\n')
        else:
            f.write(f'  {off_name},\n')
        first = False

        if isinstance(metric, (CounterEnumMetric, GaugeEnumMetric)):
            for idx, value in enumerate(metric.enum.values):
                # A deprecated value keeps its slot under a placeholder name
                # so later offsets never shift
                val = camel2snake(value.name) + ('_DEPRECATED' if value.deprecated else '')
                val_off_name = f'FD_METRICS_{metric.type.name.upper()}_{prefix.upper()}_{full_name}_{val}_OFF'
                if idx == 0:
                    f.write(f'  {val_off_name} = {off_name},\n')
                else:
                    f.write(f'  {val_off_name},\n')
        elif isinstance(metric, HistogramMetric):
            # Histogram occupies 17 slots (136/8). Sentinel ensures correct next offset.
            f.write(f'  {off_name}_END = {off_name} + 16,\n')

    if end_name:
        f.write(f'  {end_name},\n')

    f.write('};\n\n')

def _histogram_edges(metric: HistogramMetric) -> List[int]:
    """Bucket edges in the metric's unit, spaced like fd_histf_new.  Fixed
    at build time so ticks histograms bucket the same on every node."""
    lo = max(int(metric.min), 1)
    hi = max(int(metric.max), lo + 14)
    edges = [lo]
    for i in range(2, 15):
        e = int(0.5 + edges[-1] * pow(hi / edges[-1], 1.0 / (16 - i)))
        edges.append(max(e, edges[-1] + 1))
    edges.append(hi)
    return edges

def _write_metric(f: TextIO, metric: Metric, prefix: str):
    full_name = camel2snake(metric.name)
    description = ' '.join([line.strip() for line in metric.description.split('\n')]).strip()
    converter = 'NONE'
    if isinstance(metric, HistogramMetric):
        converter = metric.converter.name
    elif hasattr(metric, 'converter'):
        converter = metric.converter.name

    export_name = metric.prometheus_name(prefix, full_name.lower())
    f.write(f'#define FD_METRICS_{metric.type.name.upper()}_{prefix.upper()}_{full_name}_NAME "{export_name}"\n')
    f.write(f'#define FD_METRICS_{metric.type.name.upper()}_{prefix.upper()}_{full_name}_TYPE (FD_METRICS_TYPE_{metric.type.name})\n')
    f.write(f'#define FD_METRICS_{metric.type.name.upper()}_{prefix.upper()}_{full_name}_DESC "{description}"\n')
    f.write(f'#define FD_METRICS_{metric.type.name.upper()}_{prefix.upper()}_{full_name}_CVT  (FD_METRICS_CONVERTER_{converter})\n')

    if isinstance(metric, GaugeEnumMetric) or isinstance(metric, CounterEnumMetric):
        f.write(f'#define FD_METRICS_{metric.type.name.upper()}_{prefix.upper()}_{full_name}_CNT  ({len(metric.enum.values)}UL)\n')

    if isinstance(metric, HistogramMetric):
        if metric.converter == HistogramConverter.NANOSECONDS:
            edges = ', '.join(f'{e}UL' for e in _histogram_edges(metric))
            f.write(f'#define FD_METRICS_{metric.type.name.upper()}_{prefix.upper()}_{full_name}_EDGES_NS  {{ {edges} }}\n')
        else:
            f.write(f'#define FD_METRICS_{metric.type.name.upper()}_{prefix.upper()}_{full_name}_MIN  ({int(metric.min)}UL)\n')
            f.write(f'#define FD_METRICS_{metric.type.name.upper()}_{prefix.upper()}_{full_name}_MAX  ({int(metric.max)}UL)\n')

    f.write('\n')

def _write_metric_descriptor(f, full_name, metric: Metric):
    if isinstance(metric, CounterMetric):
        f.write(f'    DECLARE_METRIC( {full_name}, COUNTER ),\n')
    elif isinstance(metric, GaugeMetric):
        f.write(f'    DECLARE_METRIC( {full_name}, GAUGE ),\n')
    elif isinstance(metric, CounterEnumMetric):
        for value in metric.enum.live():
            f.write(f'    DECLARE_METRIC_ENUM( {full_name}, COUNTER, {camel2snake(metric.enum.name)}, {camel2snake(value.name)} ),\n')
    elif isinstance(metric, GaugeEnumMetric):
        for value in metric.enum.live():
            f.write(f'    DECLARE_METRIC_ENUM( {full_name}, GAUGE, {camel2snake(metric.enum.name)}, {camel2snake(value.name)} ),\n')
    elif isinstance(metric, HistogramMetric):
        if metric.converter == HistogramConverter.NANOSECONDS:
            f.write(f'    DECLARE_METRIC_HISTOGRAM_TICKS( {full_name} ),\n')
        elif metric.converter == HistogramConverter.NONE:
            f.write(f'    DECLARE_METRIC_HISTOGRAM_NONE( {full_name} ),\n')
        else:
            raise Exception(f'Unknown histogram converter: {metric.converter}')
    else:
        raise ValueError("Unknown metric type")
    pass

def _write_common(metrics: Metrics):
    with open(Path(__file__).parent / '../generated' / 'fd_metrics_all.h', 'w') as f:
        f.write('#ifndef HEADER_fd_src_disco_metrics_generated_fd_metrics_all_h\n')
        f.write('#define HEADER_fd_src_disco_metrics_generated_fd_metrics_all_h\n\n')
        f.write('/* THIS FILE IS GENERATED BY gen_metrics.py. DO NOT HAND EDIT. */\n\n')
        f.write('#include "../fd_metrics_base.h"\n')
        f.write('#include "fd_metrics_enums.h"\n\n')

        f.write('/* LINK IN offset enum */\n\n')
        _write_off_enum(f, metrics.link_in, "link")

        f.write('/* TILE offset enum */\n\n')
        _write_off_enum(f, metrics.common, "tile")

        for tile in metrics.tiles.keys():
            f.write(f'#include "fd_metrics_{tile.name.lower()}.h"\n')

        f.write('\n/* LINK IN metric properties */\n\n')
        for metric in metrics.link_in:
            _write_metric(f, metric, "link")

        f.write('/* TILE metric properties */\n\n')
        for metric in metrics.common:
            _write_metric(f, metric, "tile")

        # _TOTAL counts descriptors (deprecated enum values have none); the
        # storage width, with their slots, is FD_METRICS_TILE_OFF
        offset = sum([int(metric.footprint()/8) for metric in metrics.common])
        f.write(f'\n#define FD_METRICS_ALL_TOTAL ({sum(m.count() for m in metrics.common)}UL)\n')
        f.write(f'extern const fd_metrics_meta_t FD_METRICS_ALL[FD_METRICS_ALL_TOTAL];\n')
        f.write(f'\n#define FD_METRICS_ALL_LINK_IN_TOTAL ({len(metrics.link_in)}UL)\n')
        f.write(f'extern const fd_metrics_meta_t FD_METRICS_ALL_LINK_IN[FD_METRICS_ALL_LINK_IN_TOTAL];\n')

        # Max size of any particular tiles metrics
        max_offset = 0
        for (tile, tile_metrics) in metrics.tiles.items():
            tile_offset = sum([int(metric.footprint() / 8) for metric in tile_metrics])
            if tile_offset > max_offset:
                max_offset = tile_offset

        # Kind of a hack for now.  Different tiles should get a different size.
        f.write(f'\n#define FD_METRICS_TOTAL_SZ (8UL*{max_offset+offset}UL)\n')
        f.write(f'\n#define FD_METRICS_TILE_KIND_CNT {len(metrics.tiles)}\n')
        f.write(f'extern const char * FD_METRICS_TILE_KIND_NAMES[FD_METRICS_TILE_KIND_CNT];\n')
        f.write(f'extern const ulong FD_METRICS_TILE_KIND_SIZES[FD_METRICS_TILE_KIND_CNT];\n')
        f.write(f'extern const fd_metrics_meta_t * FD_METRICS_TILE_KIND_METRICS[FD_METRICS_TILE_KIND_CNT];\n')
        f.write('\n#endif /* HEADER_fd_src_disco_metrics_generated_fd_metrics_all_h */\n')

    with open(Path(__file__).parent / '../generated' / 'fd_metrics_all.c', 'w') as f:
        f.write('/* THIS FILE IS GENERATED BY gen_metrics.py. DO NOT HAND EDIT. */\n')
        f.write('#include "fd_metrics_all.h"\n\n')

        f.write('const fd_metrics_meta_t FD_METRICS_ALL[FD_METRICS_ALL_TOTAL] = {\n')
        for metric in metrics.common:
            full_name = f'TILE_{camel2snake(metric.name)}'
            _write_metric_descriptor(f, full_name, metric)
        f.write('};\n\n')

        f.write('const fd_metrics_meta_t FD_METRICS_ALL_LINK_IN[FD_METRICS_ALL_LINK_IN_TOTAL] = {\n')
        for metric in metrics.link_in:
            full_name = f'LINK_{camel2snake(metric.name)}'
            _write_metric_descriptor(f, full_name, metric)
        f.write('};\n\n')

        for tile in Tile:
            if tile not in metrics.tiles: continue
            tile_metrics = metrics.tiles[tile]
            if sum([int(m.count()) for m in tile_metrics]) == 0: continue
            f.write(f'const fd_metrics_meta_t FD_METRICS_{tile.name}[FD_METRICS_{tile.name}_TOTAL] = {{\n')
            for metric in tile_metrics:
                full_name = f'{tile.name}_{camel2snake(metric.name)}'
                _write_metric_descriptor(f, full_name, metric)
            f.write('};\n\n')

        f.write(f'const char * FD_METRICS_TILE_KIND_NAMES[FD_METRICS_TILE_KIND_CNT] = {{\n')
        for tile in Tile:
            if tile in metrics.tiles:
                f.write(f'    "{tile.kind}",\n')
        f.write('};\n\n')

        f.write(f'const ulong FD_METRICS_TILE_KIND_SIZES[FD_METRICS_TILE_KIND_CNT] = {{\n')
        for tile in Tile:
            if tile in metrics.tiles:
                f.write(f'    FD_METRICS_{tile.name}_TOTAL,\n')
        f.write('};\n')

        f.write(f'const fd_metrics_meta_t * FD_METRICS_TILE_KIND_METRICS[FD_METRICS_TILE_KIND_CNT] = {{\n')
        for tile in Tile:
            if tile in metrics.tiles:
                tile_metrics = metrics.tiles[tile]
                total = sum([int(m.count()) for m in tile_metrics])
                if total > 0:
                    f.write(f'    FD_METRICS_{tile.name},\n')
                else:
                    f.write(f'    NULL,\n')
        f.write('};\n')


def _write_tile(tile: Tile, metrics: List[Metric]):
    with open(Path(__file__).parent / '../generated' / f'fd_metrics_{tile.name.lower()}.h', 'w') as f:
        f.write('#ifndef HEADER_fd_src_disco_metrics_generated_fd_metrics_' + tile.name.lower() + '_h\n')
        f.write('#define HEADER_fd_src_disco_metrics_generated_fd_metrics_' + tile.name.lower() + '_h\n\n')
        f.write('/* THIS FILE IS GENERATED BY gen_metrics.py. DO NOT HAND EDIT. */\n\n')
        f.write('#include "../fd_metrics_base.h"\n')
        f.write('#include "fd_metrics_enums.h"\n\n')

        if metrics:
            _write_off_enum(f, metrics, tile.name.lower(), start_expr='FD_METRICS_TILE_OFF')

        for metric in metrics:
            _write_metric(f, metric, tile.name.lower())

        total = sum([int(metric.count()) for metric in metrics])
        f.write(f'#define FD_METRICS_{tile.name}_TOTAL ({total}UL)\n')
        if total > 0:
            f.write(f'extern const fd_metrics_meta_t FD_METRICS_{tile.name}[FD_METRICS_{tile.name}_TOTAL];\n')
        f.write('\n#endif /* HEADER_fd_src_disco_metrics_generated_fd_metrics_' + tile.name.lower() + '_h */\n')


def _write_enums(enums: List[MetricEnum], common_offset: int):
    with open(Path(__file__).parent / '../generated' / 'fd_metrics_enums.h', 'w') as f:
        f.write('#ifndef HEADER_fd_src_disco_metrics_generated_fd_metrics_enums_h\n')
        f.write('#define HEADER_fd_src_disco_metrics_generated_fd_metrics_enums_h\n\n')
        f.write('/* THIS FILE IS GENERATED BY gen_metrics.py. DO NOT HAND EDIT. */\n\n')
        f.write(f'#define FD_METRICS_TILE_OFF ({common_offset}UL)\n\n')
        for enum in enums:
            f.write(f'#define FD_METRICS_ENUM_{camel2snake(enum.name)}_NAME "{camel2snake(enum.name).lower()}"\n')
            f.write(f'#define FD_METRICS_ENUM_{camel2snake(enum.name)}_CNT ({len(enum.values)}UL)\n')
            for idx, enum_value in enumerate(enum.values):
                if enum_value.deprecated: continue   # keeps its index, no name
                f.write(f'#define FD_METRICS_ENUM_{camel2snake(enum.name)}_V_{camel2snake(enum_value.name)}_IDX  {idx}\n')
                tag = camel2snake(enum_value.name).lower()
                f.write(f'#define FD_METRICS_ENUM_{camel2snake(enum.name)}_V_{camel2snake(enum_value.name)}_NAME "{tag}"\n')
            if len(enum.values) <= 64:
                f.write(f'#define FD_METRICS_ENUM_{camel2snake(enum.name)}_G_ALL_MASK (0x{enum.group_mask(EnumGroup("All", enum.live())):x}UL)\n')
            for group in enum.groups:
                f.write(f'#define FD_METRICS_ENUM_{camel2snake(enum.name)}_G_{camel2snake(group.name)}_MASK (0x{enum.group_mask(group):x}UL)\n')
            f.write('\n')
        f.write('#endif /* HEADER_fd_src_disco_metrics_generated_fd_metrics_enums_h */\n')

def write_codegen(metrics: Metrics):
    os.makedirs(Path(__file__).parent / '../generated', exist_ok=True)

    _write_common(metrics)
    common_offset = sum([int(metric.footprint()/8) for metric in metrics.common])
    for (tile, tile_metrics) in metrics.tiles.items():
        _write_tile(tile, tile_metrics)
    _write_enums(list(metrics.enums.values()), common_offset)

    print(f'Generated {metrics.count()} metrics for {len(metrics.tiles)} tiles')
