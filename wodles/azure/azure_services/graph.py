#!/usr/bin/env python3
#
# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute
# it and/or modify it under the terms of GPLv2

import logging
import sys
from datetime import timedelta
from hashlib import md5
from json import dumps
from os.path import abspath, dirname
from urllib.parse import urlparse

from dateutil.parser import parse
from requests import HTTPError, get

sys.path.insert(0, dirname(dirname(abspath(__file__))))

from azure_utils import (
    DATETIME_MASK,
    get_token,
    offset_to_datetime,
    read_auth_file,
    send_message,
)
from db import orm
from db.utils import (
    create_new_row,
    get_processed_event_keys,
    remove_processed_events_before,
    save_processed_event,
    update_row_object,
)

URL_GRAPH = 'https://graph.microsoft.com'
# Graph returns some entries after others with a later activityDateTime, and Microsoft gives no bound for that
# delay, so every run asks again for the entries this long before the newest date processed and skips the ones
# already sent. An entry returned later than this after a run has gone past it is still missed.
LOOKBACK = timedelta(hours=2)


def start_graph(args):
    """Run the Microsoft Graph integration processing the logs available for the given query and offset values in
    the configuration. The client or application must have permission to access Microsoft Graph."""
    logging.info('Azure Graph starting.')

    # Read credentials
    if args.graph_auth_path and args.graph_tenant_domain:
        logging.debug(f"Graph: Using the auth file {args.graph_auth_path} for authentication")
        client, secret = read_auth_file(
            auth_path=args.graph_auth_path, fields=('application_id', 'application_key')
        )
    else:
        logging.error('Graph: No parameters have been provided for authentication.')
        sys.exit(1)

    # Get the token
    logging.info('Graph: Getting authentication token.')
    token = get_token(
        client_id=client,
        secret=secret,
        domain=args.graph_tenant_domain,
        scope=f'{URL_GRAPH}/.default',
    )
    headers = {'Authorization': f'Bearer {token}'}

    # Build the query
    logging.info('Graph: Building the url.')
    md5_hash = md5(args.graph_query.encode()).hexdigest()
    url = build_graph_url(
        query=args.graph_query,
        offset=args.graph_time_offset,
        reparse=args.reparse,
        md5_hash=md5_hash,
    )
    logging.info(f'Graph: The URL is "{url}"')

    # Get events
    logging.info('Graph: Pagination starts')
    try:
        get_graph_events(
            url=url,
            headers=headers,
            md5_hash=md5_hash,
            query=args.graph_query,
            tag=args.graph_tag,
            tenant=args.graph_tenant_domain,
            reparse=args.reparse,
        )
    except HTTPError as e:
        logging.error(f'Graph: {e}')
    logging.info('Graph: End')


def build_graph_url(query: str, offset: str, reparse: bool, md5_hash: str):
    """Build the URL to use with the specified service filtering its results by the desired_datetime.

    Parameters
    ----------
    offset : str
        The filtering condition for the query.
    md5_hash : str
        md5 value used to search the query in the file containing the dates.

    Returns
    -------
    str
        The required URL for the requested query.
    """
    try:
        item = orm.get_row(orm.Graph, md5=md5_hash)
        if item is None:
            item = create_new_row(
                table=orm.Graph,
                query=query,
                md5_hash=md5_hash,
                offset=offset,
            )
    except orm.AzureORMError as e:
        logging.error(
            f'Error trying to obtain row object from "{orm.Graph.__tablename__}" using md5="{md5}": {e}'
        )
        sys.exit(1)

    min_str = item.min_processed_date
    max_str = item.max_processed_date
    min_datetime = parse(min_str, fuzzy=True)
    max_datetime = parse(max_str, fuzzy=True)
    desired_datetime = offset_to_datetime(offset) if offset else max_datetime
    desired_str = desired_datetime.strftime(DATETIME_MASK)
    filtering_condition = (
        'createdDateTime' if 'signins' in query.lower() else 'activityDateTime'
    )
    # Entries older than the oldest date processed are left to the time_offset backfill, which starts from it
    window_start = max(min_datetime, max_datetime - LOOKBACK)
    window_str = window_start.strftime(DATETIME_MASK)

    # If reparse was provided, get the logs ignoring if they were already processed
    if reparse:
        filter_value = f'{filtering_condition}+ge+{desired_str}'
    # Build the filter taking into account the min and max values from the file
    else:
        if desired_datetime < min_datetime:
            logging.debug(f"Graph: Making request query for the following intervals: "
                          f"from {desired_str} to {min_str} and from {window_str}")
            filter_value = (
                f'({filtering_condition}+lt+{min_str}+and+{filtering_condition}+ge+{desired_str})'
                f'+or+({filtering_condition}+ge+{window_str})'
            )
        elif desired_datetime > max_datetime:
            logging.debug(f"Graph: Making request for the following interval: from {desired_str}")
            filter_value = f'{filtering_condition}+ge+{desired_str}'
        else:
            logging.debug(f"Graph: Making request for the following interval: from {window_str}")
            filter_value = f'{filtering_condition}+ge+{window_str}'

    logging.debug(f'Graph: The search starts for query: "{query}" using {filter_value}')
    return f'{URL_GRAPH}/v1.0/{query}{"?" if "?" not in query else ""}&$filter={filter_value}'


def event_key(value: dict, date: str) -> str:
    """Key that tells a Graph entry apart from the others of the same query, to avoid sending it again when a
    later run asks for it again. The date goes with the id in case an id is ever reused for another entry, and an
    entry without an id is told apart by its whole content.

    Parameters
    ----------
    value : dict
        The entry as Graph returned it.
    date : str
        The date of the entry.

    Returns
    -------
    str
        The key of the entry.
    """
    event_id = value.get('id')
    if event_id:
        return f'{event_id}|{date}'
    return md5(dumps(value, sort_keys=True).encode()).hexdigest()


def prune_processed_events(md5_hash: str):
    """Remove the entries already sent that no later run asks for again, so they don't pile up in the database.

    Parameters
    ----------
    md5_hash : str
        md5 value used to search the query in the file containing the dates.
    """
    try:
        item = orm.get_row(orm.Graph, md5=md5_hash)
    except orm.AzureORMError as e:
        logging.error(f'Error trying to obtain row object from "{orm.Graph.__tablename__}" using '
                      f'md5="{md5_hash}": {e}')
        return
    if item is None:
        return
    window_start = max(parse(item.min_processed_date, fuzzy=True),
                       parse(item.max_processed_date, fuzzy=True) - LOOKBACK)
    remove_processed_events_before(md5_hash=md5_hash, event_date=window_start.strftime(DATETIME_MASK))


def get_graph_events(url: str, headers: dict, md5_hash: str, query: str, tag: str, tenant: str,
                     reparse: bool = False, processed_keys: set = None, seed_window: tuple = None):
    """Request the data using the specified url and process the values in the response.

    Parameters
    ----------
    url : str
        The url for the request.
    headers : dict
        The header for the request, containing the authentication token.
    md5_hash : str
        md5 value used to search the query in the file containing the dates.
    tenant : str
        The tenant domain.
    reparse : bool
        Send the entries again even if they were already sent.
    processed_keys : set
        Keys of the entries already sent, shared with the following pages. Loaded from the database if not given.
    seed_window : tuple
        Start and end of the interval whose entries a previous version already sent without recording them, so
        they're recorded without sending them again. Only set on the first run after upgrading.

    Raises
    ------
    HTTPError
        If the response for the request is not 200 OK.
    """
    if processed_keys is None:
        processed_keys = set() if reparse else get_processed_event_keys(md5_hash=md5_hash)
        if not reparse and not processed_keys:
            # No entry recorded for a query that already sent some: a previous version sent the entries in the
            # lookback window without recording them, so record them now instead of sending them again. The
            # newest entry sent is always kept recorded, so this can't be a later run with nothing to skip.
            try:
                item = orm.get_row(orm.Graph, md5=md5_hash)
            except orm.AzureORMError as e:
                logging.error(f'Error trying to obtain row object from "{orm.Graph.__tablename__}" using '
                              f'md5="{md5_hash}": {e}')
                item = None
            if item is not None:
                min_datetime = parse(item.min_processed_date, fuzzy=True)
                max_datetime = parse(item.max_processed_date, fuzzy=True)
                if max_datetime > min_datetime:
                    seed_window = (max(min_datetime, max_datetime - LOOKBACK), max_datetime)

    logging.debug(f"Graph request - URL: {url}")
    logging.info("Graph: Requesting data")
    response = get(url=url, headers=headers, timeout=10)

    if response.status_code == 200:
        response_json = response.json()
        values_json = response_json.get('value')
        for value in values_json:
            try:
                date = value['activityDateTime']
            except KeyError:
                date = value['createdDateTime']
            key = event_key(value, date)
            if not reparse and key in processed_keys:
                logging.debug(f'Graph: Skipping the entry "{key}" because it was already sent.')
                continue
            if seed_window and seed_window[0] <= parse(date, fuzzy=True) <= seed_window[1]:
                logging.debug(f'Graph: Recording the entry "{key}" as already sent by a previous version.')
                save_processed_event(md5_hash=md5_hash, event_key=key, event_date=date)
                processed_keys.add(key)
                continue
            if 'initiatedBy' in value and value['initiatedBy'] is not None:
                app_value = value['initiatedBy'].get('app')
                if app_value is None or isinstance(app_value, str):
                    value['initiatedBy'].pop('app', None)
                user_value = value['initiatedBy'].get('user')
                if user_value is None or isinstance(user_value, str):
                    value['initiatedBy'].pop('user', None)

            if 'status' in value:
                if value['status'] is None or isinstance(value['status'], str):
                    value.pop('status', None)
            value['azure_tag'] = 'azure-ad-graph'
            if tag:
                value['azure_aad_tag'] = tag
            json_result = dumps(value)
            logging.info('Graph: Sending event by socket.')
            send_message(json_result)
            # Stored after the entry is sent: a failure in between resends it instead of losing it
            save_processed_event(md5_hash=md5_hash, event_key=key, event_date=date)
            processed_keys.add(key)
            update_row_object(
                table=orm.Graph,
                md5_hash=md5_hash,
                new_min=date,
                new_max=date,
                query=query,
            )

        if len(values_json) == 0:
            logging.info(f'Graph: There are no new results for {tenant}')
        next_url = response_json.get('@odata.nextLink')

        if next_url:
            parsed_next_url = urlparse(next_url)
            if parsed_next_url.scheme != 'https' or parsed_next_url.netloc != urlparse(URL_GRAPH).netloc:
                logging.error(f'Graph: Rejecting pagination URL outside "{URL_GRAPH}": {next_url}')
                return
            logging.info(f"Graph: Requesting data from next page")
            logging.debug(f"Iterating to next url: {next_url}")
            get_graph_events(
                url=next_url, headers=headers, md5_hash=md5_hash, query=query, tag=tag, tenant=tenant,
                reparse=reparse, processed_keys=processed_keys, seed_window=seed_window
            )
        else:
            prune_processed_events(md5_hash=md5_hash)
    elif response.status_code == 400:
        logging.error(f'Bad Request for url: {response.url}')
        logging.error(
            f'Ensure the URL is valid and there is data available for the specified datetime.'
        )
    else:
        logging.error(f"Error with Graph request: {response.json()}")
        response.raise_for_status()
