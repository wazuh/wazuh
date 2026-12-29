# WAZUH_STATIC_LIBS: each executable of the Linux agent carries its libraries and modules, so the only shared libraries
# it uses are those of the system.

# Every add_library(SHARED) of the tree creates a static library instead
set_property(GLOBAL PROPERTY TARGET_SUPPORTS_SHARED_LIBS FALSE)
add_definitions(-DWAZUH_STATIC_LIBS)
link_directories(${SRC_FOLDER}/external/libdb/build_unix ${SRC_FOLDER}/external/dbus/lib)

# libwazuhext has no code of its own: it bundles the external libraries. Pass them on to the executables, without the
# linker options that are for the shared library.
function(wazuh_static_libs_wazuhext)
  get_target_property(libraries wazuhext LINK_LIBRARIES)
  list(FILTER libraries EXCLUDE REGEX "^-Wl,")
  string(REPLACE ";" "," libraries "${libraries}")
  set_target_properties(wazuhext PROPERTIES LINK_LIBRARIES ""
                                            INTERFACE_LINK_LIBRARIES "$<LINK_GROUP:RESCAN,${libraries}>")
endfunction()

# Adds to the target a table with the module functions that the given sources look up by name (sym_load.c)
function(wazuh_static_libs_symbols target)
  set(names)
  foreach(source ${ARGN})
    file(READ ${SRC_FOLDER}/${source} content)
    string(REGEX MATCHALL "so_get_function_sym\\([a-z_>-]+, \"[a-z_]+\"" calls "${content}")
    foreach(call ${calls})
      string(REGEX REPLACE ".*\"([a-z_]+)\"" "\\1" name "${call}")
      list(APPEND names ${name})
    endforeach()
  endforeach()
  list(REMOVE_DUPLICATES names)

  set(declarations)
  set(entries)
  foreach(name ${names})
    string(APPEND declarations "extern void ${name}(void);\n")
    string(APPEND entries "    {\"${name}\", (void *)${name}},\n")
  endforeach()
  set(table ${CMAKE_BINARY_DIR}/${target}-symbols.c)
  file(WRITE ${table} "#include <stddef.h>\n#include \"sym_load.h\"\n\n${declarations}\nconst so_symbol_t so_symbols[] = {\n${entries}"
                      "    {NULL, NULL}};\n")
  target_sources(${target} PRIVATE ${table})
endfunction()
