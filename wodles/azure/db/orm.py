#!/usr/bin/env python3
#
# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute
# it and/or modify it under the terms of GPLv2

from hashlib import md5
import json
import logging
from datetime import datetime, timezone
from os import remove
from os.path import abspath, dirname, exists, getsize, join
from typing import Any, Dict, Optional, Union

from dateutil.parser import ParserError, parse
from sqlalchemy import Column, Integer, String, Text, UniqueConstraint, create_engine, delete, update
from sqlalchemy.exc import IntegrityError, OperationalError, StatementError
from sqlalchemy.orm import declarative_base, sessionmaker
from sqlalchemy.sql.expression import select

MODULE_ROOT_DIR = dirname(dirname(abspath(__file__)))
DATABASE_NAME = 'azure.db'
database_path = join(MODULE_ROOT_DIR, DATABASE_NAME)
LAST_DATES_NAME = 'last_dates.json'
last_dates_path = join(MODULE_ROOT_DIR, LAST_DATES_NAME)
last_dates_default_contents = {'log_analytics': {}, 'graph': {}, 'storage': {}}

LAST_DATES_MAX_FIELD_NAME = 'max'
LAST_DATES_MIN_FIELD_NAME = 'min'

engine = create_engine('sqlite:///' + database_path, echo=False)
session = sessionmaker(bind=engine)()
Base = declarative_base()


class AzureTable:
    md5 = Column(Text, primary_key=True)
    query = Column(Text, nullable=False)
    min_processed_date = Column(String(28), nullable=False)
    max_processed_date = Column(String(28), nullable=False)

    def __init__(self, md5: str, query: str, min_processed_date: str, max_processed_date: str):
        self.md5 = md5
        self.query = query
        self.min_processed_date = min_processed_date
        self.max_processed_date = max_processed_date


class Graph(AzureTable, Base):
    __tablename__ = 'graph'
    __table_args__ = (UniqueConstraint('md5', name='md5_restriction'),)


class LogAnalytics(AzureTable, Base):
    __tablename__ = 'log_analytics'
    __table_args__ = (UniqueConstraint('md5', name='md5_restriction'),)


class Storage(AzureTable, Base):
    __tablename__ = 'storage'
    __table_args__ = (UniqueConstraint('md5', name='md5_restriction'),)


class StorageBlobOffset(Base):
    """Bytes already processed from each append blob, so later runs only read what was appended since."""
    __tablename__ = 'storage_blob_offset'
    md5 = Column(Text, primary_key=True)
    container = Column(Text, primary_key=True)
    blob = Column(Text, primary_key=True)
    creation_time = Column(Text, nullable=False)
    processed_bytes = Column(Integer, nullable=False)


class GraphProcessedEvent(Base):
    """Entry already sent for each Graph query, so a later run that asks again for the entries around the newest
    date processed, to collect the ones Graph returns late, doesn't send them again."""
    __tablename__ = 'graph_processed_event'
    md5 = Column(Text, primary_key=True)
    event_key = Column(Text, primary_key=True)
    event_date = Column(Text, nullable=False)


class LogAnalyticsIngestion(Base):
    """Ingestion time and TimeGenerated of the last record processed for each Log Analytics query, in the order the
    results are sorted, so later runs also get the records ingested after a run with an older TimeGenerated."""
    __tablename__ = 'log_analytics_ingestion'
    md5 = Column(Text, primary_key=True)
    ingestion_time = Column(Text, nullable=False)
    time_generated = Column(Text, nullable=False)


class AzureORMError(Exception):
    pass


def add_row(row: Base):
    """Insert a new row object into the database.

    Parameters
    ----------
    row : Base
        The row object to insert into the database.

    Raises
    ------
    AzureORMError
    """
    try:
        session.add(row)
        session.commit()
    except (IntegrityError, OperationalError) as e:
        session.rollback()
        raise AzureORMError(str(e))


def check_database_integrity() -> bool:
    """Create a database file if not present and migrate from an old last_dates.json file if required.

    Returns
    -------
    bool
        True if the check finished successfully, False otherwise.
    """
    logging.info('Checking database integrity')
    create_db()

    # Check if a migration from an old last_dates_file is required
    if exists(last_dates_path) and getsize(last_dates_path) > 0:
        try:
            migrate_from_last_dates_file()
        except Exception as e:
            logging.error(f'Error during last_dates file migration process: {e}')
            return False
        try:
            remove(last_dates_path)
        except OSError:
            logging.warning(f'It was not possible to remove the old last_dates file at {last_dates_path}')
    logging.info('Database integrity check finished')
    return True


def create_db():
    """Create the Azure database if it does not exist yet."""
    Base.metadata.create_all(engine)


def get_row(table: Base, md5: str) -> AzureTable:
    """Get a row from the specified table using the md5 value provided.

    Returns
    -------
    AzureTable
        The row object if present or False if an exception was caught when attempting to obtain the row object.

    Raises
    ------
    AzureORMError
    """
    try:
        return session.scalars(select(table).filter_by(md5=md5).limit(1)).first()
    except (IntegrityError, OperationalError, AttributeError) as e:
        raise AzureORMError(str(e))


def get_all_rows(table: Base) -> list:
    """Get a list of all the rows available for the given table. For testing purposes.

    Returns
    -------
    list
        A list containing the different row objects available or False if an exception was raised.

    Raises
    ------
    AzureORMError
    """
    try:
        return session.execute(select(table)).scalars().all()
    except (IntegrityError, OperationalError, AttributeError) as e:
        raise AzureORMError(str(e))


def migrate_from_last_dates_file():
    """Load a 'last_dates.json' file and insert its contents into the database."""
    logging.info('Migration from an old last_dates file is necessary. ')
    last_dates_content = load_dates_json()
    keys = last_dates_content.keys()
    for service in [Graph, LogAnalytics, Storage]:
        if service.__tablename__ in keys:
            for md5_hash in last_dates_content[service.__tablename__].keys():
                min_value = last_dates_content[service.__tablename__][md5_hash][LAST_DATES_MIN_FIELD_NAME]
                max_value = last_dates_content[service.__tablename__][md5_hash][LAST_DATES_MAX_FIELD_NAME]
                row = service(
                    md5=md5_hash,
                    query='',
                    min_processed_date=min_value,
                    max_processed_date=max_value,
                )
                add_row(row=row)
    logging.info('The database migration process finished successfully.')


def update_row(table: Base, md5: str, min_date: str, max_date: str, query: str = None):
    """Update an existing row in the specified table.

    Parameters
    ----------
    table : Base
        The table to work with.
    md5 : str
        The key of the row object to update.
    min_date : str
        The new value for the lowest date processed.
    max_date : str
        The new value for the highest date processed.
    query : str
        The query value for the row object.

    Raises
    ------
    AzureORMError
    """
    try:
        row_data = {'min_processed_date': min_date, 'max_processed_date': max_date}
        if query:
            row_data['query'] = query
        session.execute(update(table).where(table.md5 == md5).values(row_data))
        session.commit()
    except (IntegrityError, OperationalError, StatementError) as e:
        session.rollback()
        raise AzureORMError(str(e))


def get_processed_event_keys(md5: str) -> set:
    """Get the keys of the Graph entries already sent for a query.

    Parameters
    ----------
    md5 : str
        md5 value of the query.

    Returns
    -------
    set
        The keys of the entries already sent.

    Raises
    ------
    AzureORMError
    """
    try:
        return set(session.scalars(select(GraphProcessedEvent.event_key).filter_by(md5=md5)).all())
    except (IntegrityError, OperationalError, AttributeError) as e:
        raise AzureORMError(str(e))


def add_processed_event(md5: str, event_key: str, event_date: str):
    """Store a Graph entry as already sent for a query.

    Parameters
    ----------
    md5 : str
        md5 value of the query.
    event_key : str
        Key of the entry.
    event_date : str
        Date of the entry, to remove it once no later run asks for it again.

    Raises
    ------
    AzureORMError
    """
    try:
        session.merge(GraphProcessedEvent(md5=md5, event_key=event_key, event_date=event_date))
        session.commit()
    except (IntegrityError, OperationalError, StatementError) as e:
        session.rollback()
        raise AzureORMError(str(e))


def delete_processed_events_before(md5: str, event_date: str):
    """Delete the Graph entries already sent for a query that are older than the given date.

    Parameters
    ----------
    md5 : str
        md5 value of the query.
    event_date : str
        Entries older than this date are deleted. The dates are compared as dates, not as text, because Azure
        trims the trailing zeros of the fraction.

    Raises
    ------
    AzureORMError
    """
    try:
        threshold = parse(event_date, fuzzy=True)
        rows = session.scalars(select(GraphProcessedEvent).filter_by(md5=md5)).all()
        for row in rows:
            if parse(row.event_date, fuzzy=True) < threshold:
                session.delete(row)
        session.commit()
    except (IntegrityError, OperationalError, StatementError) as e:
        session.rollback()
        raise AzureORMError(str(e))


def get_ingestion_cursor(md5: str) -> Optional[LogAnalyticsIngestion]:
    """Get the last record processed for a Log Analytics query.

    Parameters
    ----------
    md5 : str
        md5 value of the workspace and query.

    Returns
    -------
    Optional[LogAnalyticsIngestion]
        The row object if present, None otherwise.

    Raises
    ------
    AzureORMError
    """
    try:
        return session.scalars(select(LogAnalyticsIngestion).filter_by(md5=md5)).first()
    except (IntegrityError, OperationalError, AttributeError) as e:
        raise AzureORMError(str(e))


def set_ingestion_cursor(md5: str, ingestion_time: str, time_generated: str):
    """Store the last record processed for a Log Analytics query.

    Parameters
    ----------
    md5 : str
        md5 value of the workspace and query.
    ingestion_time : str
        Ingestion time of the record.
    time_generated : str
        TimeGenerated of the record.

    Raises
    ------
    AzureORMError
    """
    try:
        session.merge(LogAnalyticsIngestion(md5=md5, ingestion_time=ingestion_time, time_generated=time_generated))
        session.commit()
    except (IntegrityError, OperationalError, StatementError) as e:
        session.rollback()
        raise AzureORMError(str(e))


def get_blob_offset(md5: str, container: str, blob: str) -> Optional[StorageBlobOffset]:
    """Get the offset stored for a blob.

    Parameters
    ----------
    md5 : str
        Key of the offsets: the md5 value of the storage account name, or the one of the bookmark of a block with
        date fields in its path.
    container : str
        Name of the container holding the blob.
    blob : str
        Name of the blob.

    Returns
    -------
    Optional[StorageBlobOffset]
        The row object if present, None otherwise.

    Raises
    ------
    AzureORMError
    """
    try:
        return session.scalars(
            select(StorageBlobOffset).filter_by(md5=md5, container=container, blob=blob)
        ).first()
    except (IntegrityError, OperationalError, AttributeError) as e:
        raise AzureORMError(str(e))


def set_blob_offset(md5: str, container: str, blob: str, creation_time: str, processed_bytes: int):
    """Store the number of bytes already processed from a blob.

    Parameters
    ----------
    md5 : str
        Key of the offsets: the md5 value of the storage account name, or the one of the bookmark of a block with
        date fields in its path.
    container : str
        Name of the container holding the blob.
    blob : str
        Name of the blob.
    creation_time : str
        Creation time of the blob, to tell it apart from a blob created again with the same name.
    processed_bytes : int
        Number of bytes processed.

    Raises
    ------
    AzureORMError
    """
    try:
        session.merge(
            StorageBlobOffset(
                md5=md5, container=container, blob=blob, creation_time=creation_time, processed_bytes=processed_bytes
            )
        )
        session.commit()
    except (IntegrityError, OperationalError, StatementError) as e:
        session.rollback()
        raise AzureORMError(str(e))


def copy_blob_offsets(source_md5: str, target_md5: str, container: str, prefixes: list):
    """Copy the offsets stored under a key for the blobs under the given prefixes to another key, keeping the ones
    already stored under it.

    Parameters
    ----------
    source_md5 : str
        Key of the offsets to copy.
    target_md5 : str
        Key to copy the offsets to.
    container : str
        Name of the container holding the blobs.
    prefixes : list
        Only offsets of blobs whose name starts with one of these prefixes are copied.

    Raises
    ------
    AzureORMError
    """
    try:
        rows = session.scalars(select(StorageBlobOffset).filter_by(md5=source_md5, container=container)).all()
        for row in rows:
            if row.blob.startswith(tuple(prefixes)) and get_blob_offset(target_md5, container, row.blob) is None:
                session.add(
                    StorageBlobOffset(
                        md5=target_md5, container=container, blob=row.blob, creation_time=row.creation_time,
                        processed_bytes=row.processed_bytes
                    )
                )
        session.commit()
    except (IntegrityError, OperationalError, StatementError, AzureORMError) as e:
        session.rollback()
        raise AzureORMError(str(e))


def delete_stale_blob_offsets(md5: str, container: str, prefix: Optional[str], keep: set):
    """Delete the offsets stored for the blobs under the prefix that are not in the given set.

    Parameters
    ----------
    md5 : str
        Key of the offsets: the md5 value of the storage account name, or the one of the bookmark of a block with
        date fields in its path.
    container : str
        Name of the container holding the blobs.
    prefix : Optional[str]
        Only offsets of blobs whose name starts with this prefix are considered.
    keep : set
        Names of the blobs whose offsets must be kept.

    Raises
    ------
    AzureORMError
    """
    try:
        stored = session.scalars(
            select(StorageBlobOffset.blob).filter_by(md5=md5, container=container)
        ).all()
        for blob in stored:
            if blob.startswith(prefix or '') and blob not in keep:
                session.execute(
                    delete(StorageBlobOffset).filter_by(md5=md5, container=container, blob=blob)
                )
        session.commit()
    except (IntegrityError, OperationalError, StatementError) as e:
        session.rollback()
        raise AzureORMError(str(e))


def load_dates_json() -> dict:
    """Read the "last_dates_file" containing the different processed dates. It will be created with empty values in
    case it does not exist.

    Returns
    -------
    dict
        The contents of the "last_dates_file".

    Raises
    ------
    json.JSONDecodeError
    OSError
    """
    logging.info(f'Getting the data from {last_dates_path}.')
    try:
        if exists(last_dates_path):
            with open(last_dates_path) as file:
                contents = json.load(file)
                # This adds compatibility with "last_dates_files" from previous releases as the format was different
                for key in contents.keys():
                    for md5_hash in contents[key].keys():
                        contents[key][md5_hash] = get_min_max_values(contents[key][md5_hash])
        else:
            contents = last_dates_default_contents
        return contents
    except (json.JSONDecodeError, OSError) as e:
        logging.error(f'The file of the last dates could not be read: {e}.')
        raise e


def get_min_max_values(content: Union[Dict[str, str], str]) -> Dict[str, str]:
    """
    Validates the min and max values of the content and returns
    the corresponding value.

    Parameters
    ----------
    content : Dict[str, str]
        Content of an element inside the 'last_dates.json'.

    Returns
    -------
    Dict[str, str]
        The passed content after fields validation.

    """
    if not isinstance(content, dict):
        try:
            parse(content, fuzzy=True)
            return {
                LAST_DATES_MIN_FIELD_NAME: content,
                LAST_DATES_MAX_FIELD_NAME: content,
            }
        except ParserError:
            new_value = get_default_min_max_values()
            return {
                LAST_DATES_MIN_FIELD_NAME: new_value,
                LAST_DATES_MAX_FIELD_NAME: new_value,
            }

    final_dict = {}
    min_value = content[LAST_DATES_MIN_FIELD_NAME]
    max_value = content[LAST_DATES_MAX_FIELD_NAME]

    # Checks if min is a valid value
    min_value = validate_date_string(min_value)

    # Checks if max is a valid value
    max_value = validate_date_string(max_value)

    # If no error is raised
    if min_value is not None and max_value is not None:
        final_dict = content
    # If min is an invalid value and max is a valid value
    elif min_value is None and max_value is not None:
        # Change min to be the same as max and update json
        final_dict = {
            LAST_DATES_MIN_FIELD_NAME: max_value,
            LAST_DATES_MAX_FIELD_NAME: max_value,
        }
    # If min is a valid value and max is an invalid value
    elif min_value is not None and max_value is None:
        # Change max to be the same as min and update json
        final_dict = {
            LAST_DATES_MIN_FIELD_NAME: min_value,
            LAST_DATES_MAX_FIELD_NAME: min_value,
        }
    # min and max are invalid values
    else:
        new_value = get_default_min_max_values()
        final_dict = {
            LAST_DATES_MIN_FIELD_NAME: new_value,
            LAST_DATES_MAX_FIELD_NAME: new_value,
        }

    return final_dict


def validate_date_string(value: str, fuzzy: bool = True) -> Optional[str]:
    """
    Validates if the passed value is a valid Date string. If it
    is a valid format, returns the passed value, otherwise returns None

    Parameters
    ----------
    value : str
        Date that the functions tries to parse.
    fuzzy : bool
        Allow fuzzy parsing.


    Returns
    -------
    Optional[str]
        Returns the passed value if it is a valid date. Else it
        returns None.

    """
    try:
        parse(value, fuzzy=fuzzy)
        return value
    except ParserError:
        return None


def get_default_min_max_values() -> str:
    """
    Get the default min and max field values of the 'last_dates.json'.

    Returns
    -------
    str
        Execution date as a string with format %Y-%m-%dT%H:%M:%S.%fZ
    """
    return datetime.utcnow().replace(tzinfo=timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def create_pk(**kwargs: Any) -> str:
    """Create a deterministic MD5 hash for use as a primary key.

    Parameters
    ----------
    **kwargs : Any
        Keyword arguments to include in the hash. Keys are sorted for deterministic output.

    Returns
    -------
    str
        The hexadecimal MD5 hash string.

    Notes
    -----
    Intended for uniqueness, not for cryptographic security.
    """
    # Sort items for deterministic hashing
    sorted_items = sorted(kwargs.items())

    # Build a string representation of key-value pairs
    concatenated = "|".join(f"{k}={v}" for k, v in sorted_items)

    # Compute the MD5 hash
    return md5(concatenated.encode("utf-8")).hexdigest()  # nosec B303: MD5 used only for deterministic PK, not for security
