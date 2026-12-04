#!/usr/bin/env python3
# -*- coding: UTF-8 -*-
#
# Copyright (C) 2015, Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute
# it and/or modify it under the terms of GPLv2

import csv
import logging
from itertools import zip_longest
from os.path import dirname, realpath
from sys import path

path.append(dirname(realpath(__file__)))  # noqa: E501
from bucket import WazuhGCloudBucket


class GCSAccessLogs(WazuhGCloudBucket):
    """Class for getting Google Cloud Storage Access Logs logs"""
    def __init__(self, credentials_file: str, logger: logging.Logger, **kwargs):
        """Class constructor.

        Parameters
        ----------
        credentials_file : str
            Path to credentials file.
        logger : logging.Logger
            Logger to use.
        kwargs : any
            Additional named arguments for WazuhGCloudBucket.
        """
        super().__init__(credentials_file, logger, **kwargs)
        self.db_table_name = "access_logs"

    def load_information_from_file(self, file, blob_name: str):
        """Load the contents of an Access Logs blob and process them.

        GCS Access Logs blobs will always contain the fieldnames as the first line while the remaining lines store the
        data of the log itself. Each line is parsed on its own with its CSV quoting, so a comma inside a field does not
        split it. A line with malformed quoting or with more fields than the header is discarded.

        Parameters
        ----------
        file : iterable of str
            The lines of the blob file.
        blob_name : str
            Name of the blob, for the log messages.

        Returns
        -------
        generator
            JSON formatted events, yielded one at a time.
        """
        fieldnames = None
        for line_num, line in enumerate(file, start=1):
            try:
                # One line at a time, so an unclosed quote cannot take the next lines with it
                values = next(csv.reader([line.rstrip('\r\n')], strict=True), [])
                if not values:
                    continue
                if fieldnames is None:
                    # The fieldnames are read from the first line
                    fieldnames = [field.strip() for field in values]
                    continue
                if len(values) > len(fieldnames):
                    raise csv.Error('it has more fields than its header')
            except csv.Error as error:
                if fieldnames is None:
                    self.logger.warning(f'Discarding "{blob_name}" in {self.bucket_name}: its header is not valid: '
                                        f'{error}')
                    return
                self.logger.warning(f'Discarding line {line_num} of "{blob_name}" in {self.bucket_name}: {error}')
                continue
            # The missing fields are set to None, as csv.DictReader does
            yield dict(zip_longest(fieldnames, values), source='gcp_bucket')
