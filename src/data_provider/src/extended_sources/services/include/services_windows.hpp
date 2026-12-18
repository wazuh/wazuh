/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#pragma once

#include "iservices_utils_wrapper.hpp"
#include "iwinsvc_wrapper.hpp"
#include "iwindows_api_wrapper.hpp"
#include "json.hpp"
#include <string>
#include <vector>

/// @brief ServicesProvider class for managing Windows services.
class ServicesProvider
{
    public:
        /// @brief Constructs a ServicesProvider with a specific wrapper.
        /// @param servicesHelper A shared pointer to an IServicesHelper instance for service operations.
        /// @param winSvcWrapper A shared pointer to an IWinSvcWrapper instance for Windows
        /// service control manager operations.
        /// @param winApiWrapper A shared pointer to an IWindowsApiWrapper instance for Windows API operations.
        explicit ServicesProvider(std::shared_ptr<IServicesHelper> servicesHelper,
                                  std::shared_ptr<IWinSvcWrapper> winSvcWrapper,
                                  std::shared_ptr<IWindowsApiWrapper> winApiWrapper);

        /// @brief Default constructor.
        ServicesProvider();

        /// @brief Collects services information.
        /// @return A JSON object containing the collected services information.
        nlohmann::json collect();

        /// @brief Rewrites the kernel forms of a driver path as Win32 paths: "\SystemRoot\" and a
        /// leading "System32\" become "%SystemRoot%\", and "\??\" is removed.
        /// @param imagePath The ImagePath of a service.
        /// @return The path, to be expanded as a Win32 path.
        static std::wstring normalizeImagePath(const std::wstring& imagePath);

        /// @brief Splits a service command line into its executable and its arguments.
        /// @param commandLine The command line, environment variables expanded.
        /// @param executable Receives the executable. Unquoted, it ends at the first ".exe" or ".sys"
        /// followed by a blank, as for a path with spaces left unquoted; otherwise at the first blank.
        /// @param argv Receives the command line, argv[0] included, the arguments split as the C
        /// runtime splits them.
        static void splitImagePath(const std::wstring& commandLine,
                                   std::wstring& executable,
                                   std::vector<std::wstring>& argv);

    private:
        std::shared_ptr<IServicesHelper> m_servicesHelper;
        std::shared_ptr<IWinSvcWrapper> m_winSvcWrapper;
        std::shared_ptr<IWindowsApiWrapper> m_winApiWrapper;

        /// @brief Retrieves details of a specific service.
        /// @param scmHandle Handle to the Service Control Manager.
        /// @param svc The service status to retrieve details for.
        /// @param results The JSON array to append the service details to.
        /// @return True if successful, false otherwise.
        bool getService(SC_HANDLE scmHandle, const ENUM_SERVICE_STATUS_PROCESSW& svc, nlohmann::json& results);
};
