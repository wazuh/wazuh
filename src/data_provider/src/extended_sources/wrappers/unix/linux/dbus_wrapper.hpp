/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#pragma once

#include "idbus_wrapper.hpp"

/// @brief Wrapper class for D-Bus operations.
/// Provides an interface for D-Bus operations, allowing easier mocking and testing.
class DBusWrapper : public IDBusWrapper
{
    public:
        /// @brief Initializes a D-Bus error.
        /// @param error Pointer to the DBusError structure.
        void error_init(DBusError* error) override
        {
            ::dbus_error_init(error);
        }

        /// @brief Checks if a D-Bus error is set.
        /// @param error Pointer to the DBusError structure.
        /// @return True if the error is set, false otherwise.
        bool error_is_set(const DBusError* error) override
        {
            return ::dbus_error_is_set(error);
        }

        /// @brief Frees a D-Bus error.
        /// @param error Pointer to the DBusError structure.
        void error_free(DBusError* error) override
        {
            ::dbus_error_free(error);
        }

        /// @brief Gets a private D-Bus connection for the specified bus type.
        /// @param type The type of bus (session, system, etc.).
        /// @param error Pointer to the DBusError structure.
        /// @return Pointer to the DBusConnection, or nullptr on failure.
        /// @note Private rather than shared, so the caller owns the connection and a dropped
        /// bus does not leave a permanently unusable connection cached for the whole process.
        /// @note libdbus binds every bus connection to the lifetime of the message bus by
        /// default, which makes it call exit() once a "Disconnected" message is dispatched.
        /// Nothing here dispatches today, so this is disabled defensively: the caller owns the
        /// connection and a collector must never be able to terminate its host process.
        DBusConnection* bus_get_private(DBusBusType type, DBusError* error) override
        {
            DBusConnection* connection = ::dbus_bus_get_private(type, error);

            if (connection)
            {
                ::dbus_connection_set_exit_on_disconnect(connection, FALSE);
            }

            return connection;
        }

        /// @brief Closes a private D-Bus connection.
        /// @param connection Pointer to the DBusConnection.
        /// This function is safe to call with a nullptr.
        void connection_close(DBusConnection* connection) override
        {
            if (connection)
            {
                ::dbus_connection_close(connection);
            }
        }

        /// @brief Unreferences a D-Bus connection.
        /// @param connection Pointer to the DBusConnection.
        /// This function decrements the reference count and frees the connection if the count
        /// reaches zero. It is safe to call this function with a nullptr.
        void connection_unref(DBusConnection* connection) override
        {
            if (connection)
            {
                ::dbus_connection_unref(connection);
            }
        }

        /// @brief Creates a new D-Bus method call message.
        /// @param destination The destination bus name.
        /// @param path The object path.
        /// @param interface The interface name.
        /// @param method The method name.
        /// @return Pointer to the DBusMessage, or nullptr on failure.
        DBusMessage* message_new_method_call(const std::string& destination,
                                             const std::string& path,
                                             const std::string& interface,
                                             const std::string& method) override
        {
            return ::dbus_message_new_method_call(destination.c_str(),
                                                  path.c_str(),
                                                  interface.c_str(),
                                                  method.c_str());
        }

        /// @brief Sends a D-Bus message and waits for a reply.
        /// @param connection Pointer to the DBusConnection.
        /// @param message Pointer to the DBusMessage to send.
        /// @param timeout_milliseconds Timeout in milliseconds.
        /// @param error Pointer to the DBusError structure.
        /// @return Pointer to the DBusMessage reply, or nullptr on failure.
        DBusMessage* connection_send_with_reply_and_block(DBusConnection* connection,
                                                          DBusMessage* message,
                                                          int timeout_milliseconds,
                                                          DBusError* error) override
        {
            return ::dbus_connection_send_with_reply_and_block(connection, message, timeout_milliseconds, error);
        }

        /// @brief Unreferences a D-Bus message.
        /// @param message Pointer to the DBusMessage to unreference.
        /// This function decrements the reference count of the message and frees it if the count reaches zero.
        /// It is safe to call this function with a nullptr.
        /// @note This function does not check if the message is valid before unreferencing it
        void message_unref(DBusMessage* message) override
        {
            if (message)
            {
                ::dbus_message_unref(message);
            }
        }

        /// @brief Initializes a D-Bus message iterator.
        /// @param message Pointer to the DBusMessage to initialize the iterator for.
        /// @param iter Pointer to the DBusMessageIter to initialize.
        /// @return True if the iterator was successfully initialized, false otherwise.
        /// @note This function does not check if the message is valid before initializing the iterator.
        /// It is the caller's responsibility to ensure that the message is valid and has arguments.
        /// If the message is not valid, the behavior of this function is undefined.
        bool message_iter_init(DBusMessage* message, DBusMessageIter* iter) override
        {
            return ::dbus_message_iter_init(message, iter);
        }

        /// @brief Gets the argument type of the current element in the D-Bus message iterator.
        /// @param iter Pointer to the DBusMessageIter.
        /// @return The argument type as an integer, or -1 if the iterator is not initialized or has no arguments.
        int message_iter_get_arg_type(DBusMessageIter* iter) override
        {
            return ::dbus_message_iter_get_arg_type(iter);
        }

        /// @brief Recurses into a D-Bus message iterator to get a sub-iterator.
        /// @param iter Pointer to the DBusMessageIter to recurse into.
        /// @param subIter Pointer to the DBusMessageIter to fill with the sub-iterator.
        /// This function initializes the sub-iterator to point to the first element of the current iterator.
        void message_iter_recurse(DBusMessageIter* iter, DBusMessageIter* subIter) override
        {
            ::dbus_message_iter_recurse(iter, subIter);
        }

        /// @brief Gets the basic value of the current element in the D-Bus message iterator.
        /// @param iter Pointer to the DBusMessageIter.
        /// @param value Pointer to the location where the value will be stored.
        /// This function retrieves the value of the current element in the iterator and stores it in the provided location.
        /// The type of the value is determined by the current argument type of the iterator.
        void message_iter_get_basic(DBusMessageIter* iter, void* value) override
        {
            ::dbus_message_iter_get_basic(iter, value);
        }

        /// @brief Advances the D-Bus message iterator to the next element.
        /// @param iter Pointer to the DBusMessageIter.
        /// @return True if the iterator was successfully advanced to the next element, false if there are no more elements.
        /// This function checks if the iterator has more elements and advances it to the next element if available.
        /// If there are no more elements, it returns false and does not modify the iterator.
        bool message_iter_next(DBusMessageIter* iter) override
        {
            return ::dbus_message_iter_next(iter);
        }

        /// @brief Gets a property from a D-Bus connection.
        /// @param conn Pointer to the DBusConnection.
        /// @param busName The bus name of the service.
        /// @param objectPath The object path of the service.
        /// @param interfaceName The interface name of the property.
        /// @param propertyName The name of the property to retrieve.
        /// @param outValue Reference to a string where the property value will be stored. A
        /// uint32 property is stored in decimal.
        /// @return True if the property was successfully retrieved, false otherwise.
        bool getProperty(DBusConnection* conn,
                         const std::string& busName,
                         const std::string& objectPath,
                         const std::string& interfaceName,
                         const std::string& propertyName,
                         std::string& outValue) override
        {
            DBusMessageIter variantIter;
            DBusMessage* reply = getPropertyVariant(conn, busName, objectPath, interfaceName, propertyName, variantIter);

            if (!reply)
            {
                return false;
            }

            const auto type = message_iter_get_arg_type(&variantIter);

            if (type == DBUS_TYPE_STRING)
            {
                const char* value = nullptr;
                message_iter_get_basic(&variantIter, &value);

                if (value)
                {
                    outValue = value;
                }
            }
            else if (type == DBUS_TYPE_UINT32)
            {
                dbus_uint32_t value {0};
                message_iter_get_basic(&variantIter, &value);
                outValue = std::to_string(value);
            }

            message_unref(reply);
            return !outValue.empty();
        }

        /// @brief Gets the first command of an exec property such as ExecStart (a(sasbttttuii)).
        /// @param conn Pointer to the DBusConnection.
        /// @param busName The bus name of the service.
        /// @param objectPath The object path of the service.
        /// @param interfaceName The interface name of the property.
        /// @param propertyName The name of the property to retrieve.
        /// @param path Receives the path of the executable.
        /// @param argv Receives the command line, argv[0] included.
        /// @return True if the property holds at least one command.
        bool getExecCommand(DBusConnection* conn,
                            const std::string& busName,
                            const std::string& objectPath,
                            const std::string& interfaceName,
                            const std::string& propertyName,
                            std::string& path,
                            std::vector<std::string>& argv) override
        {
            DBusMessageIter variantIter;
            DBusMessage* reply = getPropertyVariant(conn, busName, objectPath, interfaceName, propertyName, variantIter);

            if (!reply)
            {
                return false;
            }

            DBusMessageIter commandsIter;
            DBusMessageIter commandIter;

            if (message_iter_get_arg_type(&variantIter) == DBUS_TYPE_ARRAY)
            {
                message_iter_recurse(&variantIter, &commandsIter);

                if (message_iter_get_arg_type(&commandsIter) == DBUS_TYPE_STRUCT)
                {
                    message_iter_recurse(&commandsIter, &commandIter);

                    if (message_iter_get_arg_type(&commandIter) == DBUS_TYPE_STRING)
                    {
                        const char* value = nullptr;
                        message_iter_get_basic(&commandIter, &value);
                        path = value ? value : "";

                        if (message_iter_next(&commandIter) && message_iter_get_arg_type(&commandIter) == DBUS_TYPE_ARRAY)
                        {
                            DBusMessageIter argvIter;
                            message_iter_recurse(&commandIter, &argvIter);

                            while (message_iter_get_arg_type(&argvIter) == DBUS_TYPE_STRING)
                            {
                                value = nullptr;
                                message_iter_get_basic(&argvIter, &value);
                                argv.emplace_back(value ? value : "");
                                message_iter_next(&argvIter);
                            }
                        }
                    }
                }
            }

            message_unref(reply);
            return !path.empty();
        }

    private:
        /// @brief Calls org.freedesktop.DBus.Properties.Get.
        /// @param variantIter Receives an iterator on the value of the property.
        /// @return The reply, which the caller must unreference, or nullptr on failure.
        DBusMessage* getPropertyVariant(DBusConnection* conn,
                                        const std::string& busName,
                                        const std::string& objectPath,
                                        const std::string& interfaceName,
                                        const std::string& propertyName,
                                        DBusMessageIter& variantIter)
        {
            DBusMessage* msg = message_new_method_call(busName,
                                                       objectPath,
                                                       "org.freedesktop.DBus.Properties",
                                                       "Get");

            if (!msg)
            {
                return nullptr;
            }

            const char* iface = interfaceName.c_str();
            const char* prop = propertyName.c_str();

            ::dbus_message_append_args(msg,
                                       DBUS_TYPE_STRING, &iface,
                                       DBUS_TYPE_STRING, &prop,
                                       DBUS_TYPE_INVALID);

            DBusError err;
            error_init(&err);

            DBusMessage* reply = connection_send_with_reply_and_block(conn, msg, -1, &err);
            message_unref(msg);

            if (!reply || error_is_set(&err))
            {
                if (reply)
                {
                    message_unref(reply);
                }

                error_free(&err);
                return nullptr;
            }

            DBusMessageIter iter;

            if (!message_iter_init(reply, &iter) || message_iter_get_arg_type(&iter) != DBUS_TYPE_VARIANT)
            {
                message_unref(reply);
                return nullptr;
            }

            message_iter_recurse(&iter, &variantIter);
            return reply;
        }
};
