# SPDX-License-Identifier: AGPL-3.0-or-later
from __future__ import annotations
from enum import Enum, auto


# Pattern to allow mapping strings of helpers and refs
# A complete engine reference: field name characters, '.' between levels and the escapes the engine accepts.
# Trailing whitespace is the ASCII set the engine skips, which '\s' would widen to Unicode spaces
REF_STR_PATTERN = '^\\$(?:[A-Za-z0-9_@#\\-/:?.]|\\\\[.\\\\()\\[\\],])+[ \\t\\n\\v\\f\\r]*$'
HELPER_STR_PATTERN = '^[\\w]+\\(.*\\)$'
HELPER_REF_STR_PATTERN = f'{REF_STR_PATTERN}|{HELPER_STR_PATTERN}'


class IndexerType(Enum):
    # String-like
    KEYWORD = auto()
    TEXT = auto()
    MATCH_ONLY_TEXT = auto()
    WILDCARD = auto()
    CONSTANT_KEYWORD = auto()

    # IP / Geo / Date
    IP = auto()
    GEO_POINT = auto()
    DATE = auto()
    DATE_NANOS = auto()

    # Boolean
    BOOLEAN = auto()

    # Numeric
    LONG = auto()
    INTEGER = auto()
    SHORT = auto()
    BYTE = auto()
    UNSIGNED_LONG = auto()
    FLOAT = auto()
    HALF_FLOAT = auto()
    DOUBLE = auto()
    SCALED_FLOAT = auto()

    # Objects
    OBJECT = auto()
    NESTED = auto()
    FLAT_OBJECT = auto()

    # Misc (not an ES mapping type, used internally elsewhere)
    ARRAY = auto()

    def __str__(self):
        return f'{self.name}'.lower()

    @classmethod
    def from_str(cls, name: str):
        if name == str(cls.KEYWORD):
            return cls.KEYWORD
        elif name == str(cls.TEXT):
            return cls.TEXT
        elif name == str(cls.MATCH_ONLY_TEXT):
            return cls.MATCH_ONLY_TEXT
        elif name == str(cls.WILDCARD):
            return cls.WILDCARD
        elif name == str(cls.CONSTANT_KEYWORD):
            return cls.CONSTANT_KEYWORD

        # IP / Geo / Date
        elif name == str(cls.IP):
            return cls.IP
        elif name == str(cls.GEO_POINT):
            return cls.GEO_POINT
        elif name == str(cls.DATE):
            return cls.DATE
        elif name == str(cls.DATE_NANOS):
            return cls.DATE_NANOS

        # Boolean
        elif name == str(cls.BOOLEAN):
            return cls.BOOLEAN

        # Numeric
        elif name == str(cls.LONG):
            return cls.LONG
        elif name == str(cls.INTEGER):
            return cls.INTEGER
        elif name == str(cls.SHORT):
            return cls.SHORT
        elif name == str(cls.BYTE):
            return cls.BYTE
        elif name == str(cls.UNSIGNED_LONG):
            return cls.UNSIGNED_LONG
        elif name == str(cls.FLOAT):
            return cls.FLOAT
        elif name == str(cls.HALF_FLOAT):
            return cls.HALF_FLOAT
        elif name == str(cls.DOUBLE):
            return cls.DOUBLE
        elif name == str(cls.SCALED_FLOAT):
            return cls.SCALED_FLOAT

        # Objects
        elif name == str(cls.OBJECT):
            return cls.OBJECT
        elif name == str(cls.NESTED):
            return cls.NESTED
        elif name == str(cls.FLAT_OBJECT):
            return cls.FLAT_OBJECT

        # Misc
        elif name == str(cls.ARRAY):
            return cls.ARRAY

        else:
            raise Exception(f'"{name}" is not a valid IndexerType')


class JsonType(Enum):
    STRING = auto()
    OBJECT = auto()
    NUMBER = auto()
    ARRAY = auto()
    BOOLEAN = auto()

    def __str__(self):
        return f'{self.name}'.lower()

    @classmethod
    def from_str(cls, name: str):
        if name == str(cls.STRING):
            return cls.STRING
        elif name == str(cls.OBJECT):
            return cls.OBJECT
        elif name == str(cls.NUMBER):
            return cls.NUMBER
        elif name == str(cls.ARRAY):
            return cls.ARRAY
        elif name == str(cls.BOOLEAN):
            return cls.BOOLEAN
        else:
            raise Exception(f'"{name}" is not a valid JsonType')


def indexer_to_json_type(indexer_type: IndexerType) -> JsonType:
    # Object types
    if indexer_type in {IndexerType.OBJECT, IndexerType.NESTED, IndexerType.FLAT_OBJECT}:
        return JsonType.OBJECT

    # String types
    if indexer_type in {
        IndexerType.DATE,
        IndexerType.DATE_NANOS,
        IndexerType.IP,
        IndexerType.TEXT,
        IndexerType.MATCH_ONLY_TEXT,
        IndexerType.GEO_POINT,
        IndexerType.KEYWORD,
        IndexerType.WILDCARD,
        IndexerType.CONSTANT_KEYWORD,
    }:
        return JsonType.STRING

    # Numeric types
    if indexer_type in {
        IndexerType.LONG,
        IndexerType.INTEGER,
        IndexerType.SHORT,
        IndexerType.BYTE,
        IndexerType.UNSIGNED_LONG,
        IndexerType.SCALED_FLOAT,
        IndexerType.FLOAT,
        IndexerType.HALF_FLOAT,
        IndexerType.DOUBLE,
    }:
        return JsonType.NUMBER

    # Boolean types
    if indexer_type == IndexerType.BOOLEAN:
        return JsonType.BOOLEAN

    raise Exception(
        f'Indexer type {indexer_type} does not have json representation')


class Field:
    """Class to represent the fields that are indexed

    The name includes the whole parent group fields concatenade with dots
    """

    def __init__(
            self, module: str, name: str, description: str, indexer_type: IndexerType, indexer_details: dict = None):
        # Metadata
        self.module = module
        self.name = name
        self.description = description

        # Type info
        self.indexer_type = indexer_type
        self.json_type = indexer_to_json_type(indexer_type)
        self.indexer_details = indexer_details

        # Assert additional info is passed if needed
        if self.indexer_type == IndexerType.SCALED_FLOAT:
            if not (self.indexer_details and 'scaling_factor' in self.indexer_details):
                raise Exception(
                    f'Indexer type {self.indexer_type} requires scaling_factor in indexer_details for field {self.name}')

        # if self.indexer_type == IndexerType.KEYWORD:
        #     if not (self.indexer_details and 'ignore_above' in self.indexer_details):
        #         raise Exception(
        #             f'Indexer type {self.indexer_type} requires ignore_above in indexer_details for field {self.name}')

        # Transform multi_fields to the mappings format
        if self.indexer_details and 'multi_fields' in self.indexer_details:
            self.indexer_details['fields'] = dict()
            for multi_field in self.indexer_details['multi_fields']:
                self.indexer_details['fields'][multi_field['name']] = {
                    'type': multi_field['type']
                }
            self.indexer_details.pop('multi_fields')

    def to_jschema(self) -> dict:
        """Obtains the json that describes this field in the schema

        Returns:
            dict: schema json value for this field
        """

        obj = dict()
        obj['description'] = f'Module: {self.module}\nIndexerType: {self.indexer_type}\n\n{self.description}'

        # Prepare the type schema description
        obj['type'] = [str(self.json_type)]
        if self.json_type is not JsonType.STRING:
            obj['type'].append(str(JsonType.STRING))
            obj['pattern'] = HELPER_REF_STR_PATTERN

        # allow array values; the engine expands them as field.0, field.1, ...
        item_schema = {k: v for k, v in obj.items() if k != 'description'}
        obj['type'] = obj['type'] + [str(JsonType.ARRAY), 'null']
        obj['items'] = item_schema

        return obj

    def to_jmapping(self) -> dict:
        """Obtains the json that describes the mapping in the indexer for this field

        Returns:
            dict: mapping json value for this field
        """

        obj = dict()

        # Add type description
        obj['type'] = str(self.indexer_type)

        # Add properties of the type
        if self.indexer_details:
            obj = {**obj, **self.indexer_details}

        return obj


class FieldTree:
    def __init__(self):
        self._tree = {'_root': dict()}
        self._root = self._tree['_root']
        self._children_tag = '_children'
        self._field_tag = '_field'
        self._logpar_overrides = dict()

    def _get_parts(self, path: str) -> list:
        return path.split('.')

    def _add_child_node(self, node: dict, part: str) -> dict:
        if self._children_tag not in node:
            node[self._children_tag] = dict()

        if part not in node[self._children_tag]:
            node[self._children_tag][part] = dict()

        return node[self._children_tag][part]

    def _add_field_node(self, path: str):
        parts = self._get_parts(path)
        current = self._root
        for part in parts:
            current = self._add_child_node(current, part)

        return current

    def _has_field_node(self, path: str) -> bool:
        parts = self._get_parts(path)
        current = self._root
        for part in parts:
            if self._children_tag in current and part in current[self._children_tag]:
                current = current[self._children_tag][part]
            else:
                return False

        return True

    def add_field(self, path: str, field: Field):
        node = self._add_field_node(path)
        node[self._field_tag] = field

    def _build_nested_schema(self, current: dict) -> dict:
        if self._field_tag in current:
            schema = dict(current[self._field_tag].to_jschema())
        else:
            schema = {
                'type': [str(JsonType.OBJECT)],
            }

        if self._children_tag in current:
            child_props = {}
            for child_name, child_node in current[self._children_tag].items():
                child_props[child_name] = self._build_nested_schema(child_node)
            schema['additionalProperties'] = False
            schema['properties'] = child_props

        return schema

    def _get_jschema_rec(self, properties: dict, current: dict, full_name: str):
        if self._field_tag in current:
            if '.' not in full_name:
                properties[full_name] = self._build_nested_schema(current)
            else:
                properties[full_name] = dict(current[self._field_tag].to_jschema())

            if self._children_tag in current:
                for child_name, child_node in current[self._children_tag].items():
                    self._get_jschema_rec(
                        properties, child_node, full_name + '.' + child_name)

        elif self._children_tag in current:
            if '.' not in full_name:
                # not a WCS leaf — register as object so nested-object notation is valid
                child_props = {}
                for child_name, child_node in current[self._children_tag].items():
                    child_props[child_name] = self._build_nested_schema(child_node)
                properties[full_name] = {
                    'type': [str(JsonType.OBJECT)],
                    'additionalProperties': False,
                    'properties': child_props,
                }

            for child_name, child_node in current[self._children_tag].items():
                self._get_jschema_rec(
                    properties, child_node, full_name + '.' + child_name)

        else:
            raise Exception(
                f'{full_name} field node is default parent object with no children')

    def _default_jmap_type(self) -> dict:
        return {'type': str(IndexerType.OBJECT), 'properties': {}}

    def _get_jmapping_rec(self, properties: dict, current: dict, name: str):
        # Add type maping
        if self._field_tag in current:
            properties[name] = current[self._field_tag].to_jmapping()
        else:
            properties[name] = self._default_jmap_type()

        # Add children
        if self._children_tag in current:
            properties[name]['properties'] = dict()
            for child_name, child_node in current[self._children_tag].items():
                self._get_jmapping_rec(
                    properties[name]['properties'], child_node, child_name)

    def get_jschema(self) -> dict:
        jschema = dict()

        for name, node in self._root[self._children_tag].items():
            self._get_jschema_rec(jschema, node, name)

        return jschema

    def get_jmapping(self) -> dict:
        jmapping = dict()

        for name, node in self._root[self._children_tag].items():
            self._get_jmapping_rec(jmapping, node, name)

        return jmapping

    def add_logpar_overrides(self, logpar_overrides: dict):
        for k, v in logpar_overrides.items():
            if not self._has_field_node(k):
                raise Exception(
                    f'Logpar override for field {k} not found in the field tree')

        self._logpar_overrides = logpar_overrides

    def get_jlogpar(self) -> dict:
        return self._logpar_overrides

    def _merge_dicts(self, dict1, dict2):
        for key, value in dict2.items():
            if key in dict1:
                if isinstance(value, dict) and isinstance(dict1[key], dict):
                    dict1[key] = self._merge_dicts(dict1[key], value)
                else:
                    dict1[key] = value
            else:
                dict1[key] = value
        return dict1

    def merge(self, other: FieldTree):
        for k, v in other._root[self._children_tag].items():
            if self._has_field_node(k):
                if isinstance(self._root[self._children_tag].get(k), dict):
                    self._root[self._children_tag][k] = self._merge_dicts(
                        self._root[self._children_tag].get(k, {}),
                        v
                    )
            else:
                self._root[self._children_tag][k] = v

        for k, v in other._logpar_overrides.items():
            if k in self._logpar_overrides:
                raise Exception(
                    f'Error merging logpar override, field {k} already exists')

            self._logpar_overrides[k] = v
