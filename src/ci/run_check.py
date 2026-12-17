"""
Copyright (C) Wazuh Inc.

This program is free software; you can redistribute it
and/or modify it under the terms of the GNU General Public
License (version 2) as published by the FSF - Free Software
Foundation.
"""

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from ci import utils
from ci import build_tools


def printWarningAnnotation(msg):
    """
    Emit a GitHub Actions warning annotation. The workflow command is only
    recognized at the start of a line; outside GitHub Actions it is a plain
    log line.

    Args:
        - msg(str): Single-line message to annotate the run with.

    Returns:
        - None

    Raises:
        - None
    """
    print("::warning::{}".format(" ".join(str(msg).split())), flush=True)


def checkCoverage(output, linesThreshold=90.0, functionsThreshold=90.0):
    """
    Check the coverage for a library being analyzed.

    Args:
        - output(str): Message to be shown in the stdout.
        - linesThreshold(float): Minimum lines coverage percentage (default 90.0)
        - functionsThreshold(float): Minimum functions coverage percentage (default 90.0)

    Returns:
        - None

    Raises:
        - ValueError: Raises an exception when fails for some reason.
    """
    reLines = re.search(r"lines.*: *([\d.]+)%", str(output))
    reFunctions = re.search(r"functions.*: *([\d.]+)%", str(output))

    if reLines:
        linesCoverage = reLines.group(1)
    else:
        linesCoverage = "0.0"

    if reFunctions:
        functionsCoverage = reFunctions.group(1)
    else:
        functionsCoverage = "0.0"
    if float(linesCoverage) >= linesThreshold:
        utils.printGreen(msg="[Lines Coverage {}%: PASSED]"
                         .format(linesCoverage))
    else:
        utils.printFail(msg="[Lines Coverage {}%: LOW (threshold: {}%)]".format(linesCoverage, linesThreshold))
        errorString = "Low lines coverage: {}".format(linesCoverage)
        raise ValueError(errorString)
    if float(functionsCoverage) >= functionsThreshold:
        utils.printGreen(msg="[Functions Coverage {}%: PASSED]"
                         .format(functionsCoverage))
    else:
        utils.printFail(msg="[Functions Coverage {}%: LOW (threshold: {}%)]".format(functionsCoverage, functionsThreshold))
        errorString = "Low functions coverage: {}".format(functionsCoverage)
        raise ValueError(errorString)


def runASAN(moduleName, testToolConfig):
    """
    Execute Address Sanitizer dynamic analysis tool using the test tool
    defined for a library.

    Args:
        - moduleName(str): Library to be analyzed using ASAN dynamic analysis
                           tool.
        - testToolConfig(map): Test tool parameters.

    Returns:
        - None

    Raises:
        - None
    """
    utils.printHeader(moduleName,
                      headerKey="asan")

    # Centralized build: rebuild test tools with ASAN
    build_tools.cleanInternals()
    build_tools.makeTarget(targetName="agent",
                           tests=False,
                           debug=True,
                           fsanitize=True)

    module = testToolConfig[moduleName]
    if moduleName == "syscheckd":
        path = module[0]["smoke_tests_path"]
    else:
        path = "smokeTests"
    build_tools.cleanFolder(
        moduleName=moduleName, additionalFolder=os.path.join(path, "output")
    )
    for element in module:
        # Centralized build: test tools are in build/bin
        path = os.path.join(utils.rootPath(), "build", "bin", element['test_tool_name'])
        args = ' '.join(element['args'])
        testToolCommand = "{} {}".format(path, args)
        runTestTool(
            moduleName=moduleName, testToolCommand=testToolCommand, element=element
        )

    utils.printGreen(msg="[ASAN: PASSED]")


def runAStyleCheck(moduleName):
    """
    Execute AStyle coding style analysis for the library
    code failing when one or more files need to be modified.

    Args:
        - moduleName: Library to be analyzed using AStyle coding style
                      analysis tool.
    Returns:
        - None

    Raises:
        - ValueError: Raises an exception when fails for some reason.
    """
    foldersToScan = utils.getFoldersToAStyle(moduleName=moduleName)
    astyleCommand = "astyle --options=ci/input/astyle.config --dry-run \
                    {}".format(foldersToScan)
    out = subprocess.run(
        astyleCommand,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=True,
        check=False,
    )
    if out.returncode == 0 and not out.stderr:
        stdoutString = str(out.stdout)

        if stdoutString.find("Formatted") != -1:
            utils.printFail(
                msg="One or more files do not follow the Coding \
                                 Style convention."
            )
            utils.printFail(
                msg='Execute astyle \
                                 --options=ci/input/astyle.config \
                                 "{0}/*.h" "{0}/*.hpp" "{0}/*.cpp" \
                                 for further information.'.format(moduleName)
            )

            utils.printFail(msg="[AStyle: FAILED]")
            raise ValueError(
                "Code is not complaint with the expected \
                              guidelines"
            )
    else:
        print(out.stderr.decode("utf-8", "replace"))
        utils.printFail(msg="[AStyle Check: FAILED]")
        errorString = "Error Running AStyle: {}".format(out.returncode)
        raise ValueError(errorString)
    utils.printGreen(msg="[AStyle Check: PASSED]")


def runAStyleFormat(moduleName):
    """
    Execute AStyle coding style analysis tool for the library code
    formatting all needed files.

    Args:
        - moduleName: Library to be formated using AStyle coding style
                      analysis tool.

    Returns:
        - None

    Raises:
        - ValueError: Raises an exception when fails for some reason.
    """
    foldersToScan = utils.getFoldersToAStyle(moduleName=moduleName)
    astyleCommand = "astyle --options=ci/input/astyle.config {}".format(foldersToScan)
    out = subprocess.run(
        astyleCommand,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=True,
        check=False,
    )
    if out.returncode == 0 and not out.stderr:
        utils.printGreen(msg="[AStyle Format: PASSED]")
    else:
        print(out.stderr.decode("utf-8", "replace"))
        utils.printFail(msg="[AStyle Format: FAILED]")
        errorString = "Error Running AStyle Format: {}".format(out.returncode)
        raise ValueError(errorString)


def runCoverage(moduleName, target="agent"):
    """
    Execute code coverage for a library unit tests.

    Args:
        - moduleName: Library to be analyzed using gcov and lcov tools.
        - target: Build type. <agent, winagent, manager>

    Returns:
        - None

    Raises:
        - ValueError: Raises an exception when fails for some reason.
    """
    currentDir = utils.moduleDirPath(moduleName=moduleName)

    # Save coverage report in module directory to persist after clean-internals
    reportFolder = os.path.join(currentDir, "coverage_report")

    includeDir = Path(currentDir)

    # Centralized build: find all .dir directories
    # This includes library, tests, testtool dirs - we'll exclude test sources via --exclude
    centralizedBuildDir = os.path.join(utils.rootPath(), "build", moduleName)

    paths = []
    if os.path.exists(centralizedBuildDir):
        # Walk all subdirectories to find .dir folders with .gcda files
        for root, _, _ in os.walk(centralizedBuildDir):
            if root.endswith('.dir'):
                # Check if this .dir has .gcda files
                for subroot, _, files in os.walk(root):
                    if any(f.endswith('.gcda') for f in files):
                        paths.append(root)
                        break
    utils.printHeader(moduleName=moduleName,
                      headerKey="coverage")
    folders = ""
    if not os.path.exists(reportFolder):
        os.mkdir(reportFolder)
    for aux in paths:
        folders += "--directory {} ".format(aux)

    # Build exclusion patterns based on module
    # Exclude test source files from coverage calculation
    excludePatterns = ["*/tests/*"]
    if moduleName == "shared_modules/sync_protocol":
        excludePatterns.append("*inventorySync_generated*")
    # The FIM eBPF suites carry the `syscheckd` label so `ctest -L syscheckd` runs them
    # (#42367), and their sources then emit .gcda under src/ebpf. This module's 80/80
    # thresholds were calibrated against the FIM database code alone; counting src/ebpf adds
    # ~2400 lines at ~65% and drags the module to 71.2% lines. runCppCheck excludes the same
    # tree, for the same "not what this check is about" reason.
    #
    # This does not turn the lane red today, and the exclusion is not here to stop that:
    # checkCoverage's regexes are greedy over str(bytes), so both thresholds are compared
    # against the last percentage genhtml prints and the lines figure is never read
    # (unexcluded functions coverage is 82.5%, above 80). It is here so the number the gate
    # reports is the one the thresholds were set for, and so fixing that parser does not take
    # this lane down with it.
    #
    # Added only when eBPF coverage was actually captured: lcov 2.x fails a capture whose
    # exclude pattern matches nothing ("ERROR: 'exclude' pattern ... is unused", exit 25)
    # rather than ignoring it. syscheckd/CMakeLists.txt builds src/ebpf only on Linux, so
    # winagent never captures it, and nor does a hand-run coverage pass over the database
    # suites alone.
    if moduleName == "syscheckd" and any(os.path.join("src", "ebpf") in path for path in paths):
        excludePatterns.append("*/src/ebpf/*")

    excludeArgs = " ".join('--exclude="{}"'.format(pattern) for pattern in excludePatterns) if excludePatterns else ""

    # Use mingw gcov for Windows cross-compilation
    gcovTool = ""
    if target == "winagent":
        gcovTool = "--gcov-tool i686-w64-mingw32-gcov"

    coverageCommand = "lcov {} --capture --output-file {}/code_coverage.info \
                       -rc lcov_branch_coverage=0 {} {} \
                       --include \"{}/*\" --ignore-errors mismatch -q".format(folders,
                                                                               reportFolder,
                                                                               gcovTool,
                                                                               excludeArgs,
                                                                               includeDir)
    out = subprocess.run(coverageCommand,
                         stdout=subprocess.PIPE,
                         shell=True,
                         check=False)
    if out.returncode == 0:
        utils.printGreen(msg="[lcov info: GENERATED]")
    else:
        print(out.stdout.decode("utf-8", "replace"))
        utils.printFail(msg="[lcov: FAILED]")
        errorString = "Error Running lcov: {}".format(out.returncode)
        raise ValueError(errorString)
    # Check if coverage info file has valid records before running genhtml.
    # Without records there is nothing to compare against the thresholds.
    coverageInfoFile = "{}/code_coverage.info".format(reportFolder)
    has_coverage_data = False
    try:
        with open(coverageInfoFile, "r") as f:
            for line in f:
                if line.startswith("SF:"):
                    has_coverage_data = True
                    break
    except FileNotFoundError:
        pass

    if not has_coverage_data:
        # The module/target pairs runReadyToReview exempts from coverage are
        # the only ones where an empty capture is not an error.
        if target == "winagent" and moduleName in ("data_provider",
                                                   "shared_modules/file_helper"):
            utils.printInfo(
                msg="[Coverage: NOT CHECKED - no coverage data collected for {} in {} target]".format(
                    moduleName, target)
            )
            printWarningAnnotation(
                "Coverage thresholds were not checked for {} ({}): no coverage data collected".format(
                    moduleName, target)
            )
            return
        utils.printFail(
            msg="[Coverage: FAILED - no coverage data collected ({} directories with .gcda files under {})]".format(
                len(paths), centralizedBuildDir)
        )
        raise ValueError("No coverage data collected for {} in {} target".format(
            moduleName, target))

    genhtmlCommand = "genhtml {0}/code_coverage.info --branch-coverage \
                      --output-directory {0}".format(reportFolder)
    out = subprocess.run(genhtmlCommand,
                         stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE,
                         shell=True,
                         check=False)
    if out.returncode == 0:
        utils.printGreen(msg="[genhtml info: GENERATED]")
        utils.printGreen(msg="Report: {}/index.html".format(reportFolder))
    else:
        print(out.stdout.decode("utf-8", "replace"))
        utils.printFail(msg="[genhtml: FAILED]")
        errorString = "Error Running genhtml: {}".format(out.returncode)
        raise ValueError(errorString)

    # Set coverage thresholds per module
    if moduleName == "data_provider":
        checkCoverage(out.stdout, linesThreshold=75.0, functionsThreshold=75.0)
    elif moduleName == "syscheckd":
        checkCoverage(out.stdout, linesThreshold=80.0, functionsThreshold=80.0)
    else:
        checkCoverage(out.stdout)


def runCppCheck(moduleName):
    """
    Execute cppcheck static analysis in the library code.

    Args:
        - moduleName: Library to be analyzed using cppcheck static analysis tool.

    Returns:
        - None

    Raises:
        - ValueError: Raises an exception when fails for some reason.
    """
    utils.printHeader(moduleName=moduleName, headerKey="cppcheck")

    currentDir = utils.moduleDirPath(moduleName)
    # Exclude old per-module build directories to avoid scanning CMake artifacts
    # Exclude eBPF files (kernel-space code with special macros not understood by cppcheck)
    cppcheckCommand = "cppcheck --force --std=c++17 --quiet -i{}/build -i{}/tests/build -i{}/src/ebpf {}".format(
        currentDir, currentDir, currentDir, currentDir)

    out = subprocess.run(
        cppcheckCommand,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=True,
        check=False,
    )
    if out.returncode == 0 and not out.stderr:
        utils.printGreen(msg="[Cppcheck: PASSED]")
    else:
        print(out.stdout.decode("utf-8", "replace"))
        print(out.stderr.decode("utf-8", "replace"))
        utils.printFail(msg="[Cppcheck: FAILED]")
        errorString = "Error Running cppcheck: {}".format(out.returncode)
        raise ValueError(errorString)


def runReadyToReview(moduleName, clean=False, target="agent"):
    """
    Executes all needed checks for a library in order to create a PR.

    Args:
        - moduleName: Library to be built and analyzed.
        - clean: Delete logs.
        - target: Build type. <agent, winagent, manager>

    Returns:
        - None
    """
    utils.printHeader(moduleName=moduleName, headerKey="rtr")

    # We first run the fastest tests
    runCppCheck(moduleName=moduleName)
    runAStyleCheck(moduleName=moduleName)

    # Making a full clean, downloading external dependencies and
    # building the corresponding target with tests flag enabled
    build_tools.cleanAll()
    build_tools.makeDeps(targetName=target,
                         srcOnly=False)
    build_tools.makeTarget(targetName=target,
                           tests=True,
                           debug=True,
                           fsanitize=(target != "winagent"))

    # Running UTs and coverage
    runTests(moduleName=moduleName)
    # The coverage for these modules in 'winagent' target will be added in #17008
    if (target == 'winagent' and moduleName == 'data_provider') or \
       (target == 'winagent' and moduleName == 'shared_modules/file_helper'):
        utils.printInfo(msg="Skipping coverage for {} in {} target".format(
                        moduleName, target))
    else:
        runCoverage(moduleName=moduleName, target=target)

    # We run valgrind for all targets except Windows
    # The memory analysis for Wine will be enabled in #17018
    if target != "winagent":
        runValgrind(moduleName=moduleName)

    # For the following tests we don't require the tests flag
    build_tools.cleanInternals()
    if target == "winagent":
        build_tools.cleanWindows()
    build_tools.makeTarget(targetName=target, tests=False, debug=True)

    configPath = os.path.join(utils.currentPath(), "input/test_tool_config.json")
    smokeTestConfig = utils.readJSONFile(jsonFilePath=configPath)
    # We run the test tool for syscheckd in Windows
    if moduleName == "syscheckd" and target == "winagent":
        runTestToolForWindows(moduleName=moduleName, testToolConfig=smokeTestConfig)
        # The Windows test tool run only writes the registry outputs
        runTestToolCheck(moduleName=moduleName, testCases="Registry")

    # The ASAN check is in the end. It builds again the module but with the ASAN flag
    # and runs the test tool.
    # Running this type of check in Windows will be analyzed in #17019
    if target != "winagent" and moduleName != "shared_modules/agent_metadata" and moduleName != "shared_modules/file_helper" and moduleName != "wazuh_modules/agent_info" and moduleName != "wazuh_modules/sca" and moduleName != "client-agent/https_client":
        runASAN(moduleName=moduleName,
                testToolConfig=smokeTestConfig)
        # The test tool run under ASAN only writes the file outputs
        if moduleName == "syscheckd":
            runTestToolCheck(moduleName=moduleName, testCases="AtomicActions or FileTransactions")
    if clean:
        os.chdir(os.path.join(utils.rootPath(), moduleName))
        utils.deleteLogs(moduleName=moduleName)
    utils.printGreen(msg="[RTR: PASSED]", module=moduleName)


def runScanBuild(targetName):
    """
    Execute scan-build for a defined target.

    Args:
        - targetName: Target to be analyzed using scan-build analysis tool.
                      <agent, manager, winagent>

    Returns:
        - None

    Raises:
        - ValueError: Raises an exception when fails for some reason.
    """
    utils.printHeader(moduleName=targetName, headerKey="scanbuild")
    build_tools.cleanAll()
    build_tools.cleanExternals()
    build_tools.makeDeps(targetName=targetName, srcOnly=False)
    build_tools.makeTarget(targetName=targetName, tests=False, debug=True)
    # We don't call cleanWindows() for scan-build.
    build_tools.cleanInternals()
    if targetName == "winagent":
        scanBuildCommand = "scan-build --status-bugs \
                            --use-cc=/usr/bin/i686-w64-mingw32-gcc \
                            --use-c++=/usr/bin/i686-w64-mingw32-g++-posix \
                            --analyzer-target=i686-w64-mingw32 \
                            --force-analyze-debug-code \
                            make TARGET=winagent DEBUG=1 -j4"
    else:
        scanBuildCommand = "scan-build --status-bugs \
                            --force-analyze-debug-code \
                            --exclude external/ make TARGET={} \
                            DEBUG=1 -j4".format(targetName)
    out = subprocess.run(
        scanBuildCommand,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=True,
        check=False,
    )
    if out.returncode != 0:
        utils.printFail(msg="[ScanBuild: FAILED]")
        print(scanBuildCommand)
        if out.returncode == 1:
            print(out.stdout.decode("utf-8", "replace"))
        else:
            print(out.stderr.decode("utf-8", "replace"))
        utils.printFail(msg="[SCANBUILD: FAILED]")
        errorString = "Error Running Scan-build: {}".format(out.returncode)
        raise ValueError(errorString)

    utils.printGreen(msg="[SCANBUILD: PASSED]", module=targetName)


def runTestTool(moduleName, testToolCommand, element):
    """
    Execute test tool for a module with a configuration passed by parameters.

    Args:
        - moduleName(str): Library to be built and analyzed.
        - testToolCommand(str): Literal command to be executed.
        - element(map): Test tool configuration.

    Returns:
        - None

    Raises:
        - ValueError: Raises an exception when fails for some reason.
    """
    utils.printHeader(moduleName="TESTTOOL", headerKey="testtool")
    utils.printInfo(msg=testToolCommand)
    cwd = os.getcwd()
    currentmoduleNameDir = utils.moduleDirPath(moduleName=moduleName)
    if moduleName == "syscheckd":
        smokeTestsFolder = os.path.join(
            str.rstrip(currentmoduleNameDir, " "), element["smoke_tests_path"]
        )
        outputFolder = os.path.join(smokeTestsFolder, element["output_folder"])
    else:
        smokeTestsFolder = os.path.join(currentmoduleNameDir, "smokeTests")
        outputFolder = os.path.join(currentmoduleNameDir, "output")
    if element["is_smoke_with_configuration"]:
        os.chdir(smokeTestsFolder)
        if not os.path.exists(outputFolder):
            os.makedirs(outputFolder)
    else:
        os.chdir(currentmoduleNameDir)
    out = subprocess.run(
        testToolCommand,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=True,
        check=False,
    )
    os.chdir(cwd)
    if out.returncode != 0:
        print(testToolCommand)
        print(out.stderr.decode("utf-8", "replace"))
        utils.printFail(msg="[TestTool: FAILED]")
        errorString = "Error Running TestTool: {}".format(out.returncode)
        raise ValueError(errorString)


def runTestToolForWindows(moduleName, testToolConfig):
    """
    Execute test tool for a module with a configuration passed by parameters
    for Windows OS.

    Args:
        - moduleName(str): Library to be built and analyzed.
        - testToolConfig(map): Test tool configuration.

    Returns:
        - None

    Raises:
        - None
    """
    utils.printHeader(moduleName, headerKey="wintesttool")
    winModuleName = "win" + moduleName
    module = testToolConfig[winModuleName]

    # Centralized build directory
    binDir = os.path.join(utils.rootPath(), "build", "bin")

    # Ensure runtime DLLs are available in build/bin for Wine
    collect_windows_runtime_dlls(binDir)

    # Setup WINEPATH for Wine
    winepath_str = setup_winepath()

    # Outputs of an earlier run would let the check pass on stale files
    build_tools.cleanFolder(
        moduleName=moduleName,
        additionalFolder=os.path.join(module[0]["smoke_tests_path"], "output")
    )
    for element in module:
        path = os.path.join(binDir, element['test_tool_name'])
        args = " ".join(element['args'])
        testToolCommand = f'WINEPATH="{winepath_str}" WINEARCH=win64 /usr/bin/wine {path}.exe {args}'
        runTestTool(moduleName=moduleName,
                    testToolCommand=testToolCommand,
                    element=element)

    utils.printGreen(msg="[TEST TOOL for Windows: PASSED]")


def setup_winepath():
    """
    Build WINEPATH string for running Windows executables under Wine.
    Includes paths to MinGW runtime DLLs, GCC libraries, and centralized build output.

    Returns:
        - str: Semicolon-separated WINEPATH string
    """
    binDir = os.path.join(utils.rootPath(), "build", "bin")

    dll_dirs = [
        "/usr/i686-w64-mingw32/bin",
        "/usr/i686-w64-mingw32/lib",
        utils.rootPath(),
        binDir,
    ]

    # Add GCC runtime DLL paths - prioritize -posix variant
    gcc_root = "/usr/lib/gcc/i686-w64-mingw32"
    if os.path.isdir(gcc_root):
        # First add -posix variants (higher priority)
        for sub in sorted(os.listdir(gcc_root), reverse=True):
            if "-posix" in sub:
                p = os.path.join(gcc_root, sub)
                if os.path.isdir(p):
                    dll_dirs.append(p)
        # Then add others as fallback
        for sub in sorted(os.listdir(gcc_root), reverse=True):
            if "-posix" not in sub:
                p = os.path.join(gcc_root, sub)
                if os.path.isdir(p):
                    dll_dirs.append(p)

    # De-dup + keep only existing dirs
    uniq_dirs = []
    seen = set()
    for d in (os.fspath(x) for x in dll_dirs if x and os.path.isdir(os.fspath(x))):
        if d not in seen:
            seen.add(d)
            uniq_dirs.append(d)

    return ";".join(uniq_dirs)


def safe_copy(src, dst):
    """Copy file if src exists and is different from dst."""
    if src and os.path.abspath(src) != os.path.abspath(dst):
        shutil.copyfile(src, dst)


def find_dll_in_paths(dll_name, search_paths):
    """
    Find a DLL by checking known paths first, then falling back to a walk.
    """
    for base in search_paths:
        candidate = os.path.join(base, dll_name)
        if os.path.isfile(candidate):
            return candidate

    for base in search_paths:
        found = utils.findFile(name=dll_name, path=base)
        if found:
            return found

    return ""


def collect_windows_runtime_dlls(bin_dir):
    """
    Copy MinGW runtime DLLs into build/bin to make Wine test runs reliable.
    """
    runtime_dlls = [
        "libgcc_s_dw2-1.dll",
        "libstdc++-6.dll",
        "libwinpthread-1.dll",
        "schema_validator.dll",
        "libwazuhext.dll",
    ]

    search_paths = [
        bin_dir,
        utils.rootPath(),
    ]

    for path_entry in setup_winepath().split(";"):
        if path_entry and os.path.isdir(path_entry):
            search_paths.append(path_entry)

    # De-dup while preserving order
    uniq_paths = []
    seen = set()
    for p in search_paths:
        if p not in seen:
            seen.add(p)
            uniq_paths.append(p)

    for dll_name in runtime_dlls:
        src = find_dll_in_paths(dll_name, uniq_paths)
        if src:
            safe_copy(src, os.path.join(bin_dir, dll_name))


def runTests(moduleName):
    """
    Execute library tests using CTest with labels.

    Args:
        - moduleName: Library representing the tests to be executed.

    Returns:
        - None

    Raises:
        - ValueError: Raises an exception when fails for some reason.
    """
    utils.printHeader(moduleName=moduleName,
                      headerKey="tests")

    # Centralized build: Use CTest with labels
    centralizedBuildDir = os.path.join(utils.rootPath(), "build")
    if not os.path.exists(centralizedBuildDir) or not os.path.exists(os.path.join(centralizedBuildDir, "CTestTestfile.cmake")):
        utils.printFail(msg="[Tests: CTest configuration not found]")
        raise ValueError("CTest configuration not found in centralized build directory")

    # Extract module label: "wazuh_modules/agent_info" -> "agent_info"
    #                       "shared_modules/dbsync" -> "dbsync"
    moduleLabel = os.path.basename(moduleName)

    cwd = os.getcwd()
    os.chdir(centralizedBuildDir)

    # Set up environment for Wine (Windows cross-compilation tests)
    env = os.environ.copy()
    binDir = os.path.join(centralizedBuildDir, "bin")

    # Check if this is a Windows build by looking for .exe files
    if os.path.exists(binDir):
        exeFiles = [f for f in os.listdir(binDir) if f.endswith('.exe')]
        if exeFiles:
            # Ensure runtime DLLs are available for Wine to load
            collect_windows_runtime_dlls(binDir)
            # Windows build detected, set WINEPATH and WINEARCH for Wine
            env['WINEPATH'] = setup_winepath()
            env['WINEARCH'] = 'win64'
            # Disable Wine crash dialog popup
            subprocess.run('wine reg add "HKCU\\Software\\Wine\\WineDbg" /v ShowCrashDialog /t REG_DWORD /d 0 /f',
                          shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # Run ctest with the module label. A label that selects no test is an
    # error: without it ctest exits 0 having run nothing.
    command = f'ctest -L {moduleLabel} -V --no-tests=error'
    out = subprocess.run(command,
                         stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE,
                         shell=True,
                         check=False,
                         env=env)

    os.chdir(cwd)

    if out.returncode == 0:
        utils.printGreen(msg="[All tests: PASSED]", module=moduleName)
    else:
        print(out.stdout.decode('utf-8','replace'))
        print(out.stderr.decode('utf-8','replace'))
        utils.printFail(msg="[Tests: FAILED]")
        errorString = "Error Running tests: {}".format(out.returncode)
        raise ValueError(errorString)


def runTestToolCheck(moduleName, testCases):
    """
    Results are taken in JSON format after running the test tool
    and validated using pytest.

    Args:
        - moduleName: Library to analyze test tool results using pytest tool.
        - testCases: pytest -k expression that selects the cases whose
                     output the preceding test tool run produced.

    Returns:
        - None

    Raises:
        - ValueError: Raises an exception when pytest fails, can't collect
                      the selected cases or isn't installed.
    """
    path = os.path.join(utils.currentPath(), "tests")

    # Same interpreter as build.py: the workflow installs pytest into it.
    cmd = [sys.executable, "-m", "pytest", "-svx", path,
           "--moduleName={}".format(moduleName), "-k", testCases,
           "--capture=tee-sys"]
    out = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if out.returncode == 0:
        utils.printGreen(msg="[TestTool check: PASSED]")
        return

    tailLines = 40
    for stream in (out.stdout, out.stderr):
        lines = stream.decode("utf-8", "replace").splitlines()
        if lines:
            print("\n".join(lines[-tailLines:]), flush=True)
    utils.printFail(msg="[TestTool check: FAILED]")
    raise ValueError("TestTool check for {} failed: pytest exit code {}".format(
        moduleName, out.returncode))


def getLabelTests(buildDir, label):
    """
    List the tests registered in CTest under a label, without running
    anything.

    Args:
        - buildDir(str): Configured build directory.
        - label(str): CTest label.

    Returns:
        - tests(list): One dict per test, sorted by name, with the keys
                       "name", "command" (the argument list CTest runs),
                       "workingDirectory" (CTest reports the test's binary
                       directory when the test sets none), "environment"
                       (its ENVIRONMENT entries, "NAME=value") and
                       "disabled", or None when CTest could not be queried.

    Raises:
        - None
    """
    try:
        out = subprocess.run(
            ["ctest", "--show-only=json-v1"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=buildDir,
            check=False,
        )
        if out.returncode != 0:
            return None
        ctestInfo = json.loads(out.stdout.decode("utf-8", "replace"))
        tests = []
        for test in ctestInfo["tests"]:
            properties = {prop.get("name"): prop.get("value")
                          for prop in test.get("properties", [])}
            if label in properties.get("LABELS", []) and test.get("command"):
                tests.append({
                    "name": test["name"],
                    "command": test["command"],
                    "workingDirectory": properties.get("WORKING_DIRECTORY"),
                    "environment": properties.get("ENVIRONMENT", []),
                    "disabled": bool(properties.get("DISABLED", False)),
                })
        return sorted(tests, key=lambda test: test["name"])
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None


def linksAsanRuntime(binary):
    """
    Tell whether a test binary loads the AddressSanitizer runtime, which
    valgrind cannot run.

    Args:
        - binary(str): Path of the test executable.

    Returns:
        - bool: True when ldd lists libasan among its libraries.

    Raises:
        - None
    """
    try:
        out = subprocess.run(["ldd", binary],
                             stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE,
                             check=False)
    except OSError:
        return False
    return "libasan" in out.stdout.decode("utf-8", "replace")


def runValgrind(moduleName):
    """
    Run every test of the module's CTest label under valgrind, to check
    memory errors and leaks in the library code.

    Args:
        - moduleName: Library to be analyzed using valgrind tool.

    Returns:
        - None

    Raises:
        - ValueError: Raises an exception when the tests can't be listed or
                      any of them fails under valgrind.
    """
    utils.printHeader(moduleName=moduleName,
                      headerKey="valgrind")

    # Rebuild tests without sanitizers for valgrind compatibility
    build_tools.cleanInternals()
    build_tools.makeTarget(targetName="agent",
                           tests=True,
                           debug=True,
                           fsanitize=False,
                           valgrind=True)

    # Same label runTests passes to ctest -L
    moduleLabel = os.path.basename(moduleName)
    buildDir = os.path.join(utils.rootPath(), "build")
    tests = getLabelTests(buildDir=buildDir, label=moduleLabel)
    if not tests:
        utils.printFail(msg="[Memory leak check: FAILED]")
        errorString = "No test of label '{}' to run under valgrind{}".format(
            moduleLabel, " (CTest could not be queried)" if tests is None else "")
        raise ValueError(errorString)

    valgrindCommand = ["valgrind", "--leak-check=full", "--show-leak-kinds=all",
                       "-q", "--error-exitcode=1"]
    # A test that hangs under valgrind fails here naming the test, when the
    # job timeout leaves room for it
    timeoutSeconds = 1800
    failed = []
    checked = []
    for test in tests:
        if test["disabled"]:
            utils.printInfo(msg="[{} : SKIPPED - disabled in CTest]".format(test["name"]))
            continue
        # A test that links the sanitizer runtime whatever the build flags
        # cannot start under valgrind; runTests still runs it.
        if linksAsanRuntime(test["command"][0]):
            utils.printInfo(msg="[{} : SKIPPED - links the ASan runtime]".format(test["name"]))
            continue
        env = dict(os.environ)
        env.update(entry.split("=", 1) for entry in test["environment"] if "=" in entry)
        try:
            out = subprocess.run(
                valgrindCommand + test["command"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=test["workingDirectory"] or os.path.join(buildDir, "bin"),
                env=env,
                timeout=timeoutSeconds,
                check=False,
            )
            returnCode, stdout, stderr = out.returncode, out.stdout, out.stderr
        except subprocess.TimeoutExpired as e:
            returnCode, stdout, stderr = None, e.stdout or b"", e.stderr or b""
        if returnCode == 0:
            utils.printGreen(msg="[{} : PASSED]".format(test["name"]))
        else:
            print(stdout.decode('utf-8', 'replace'))
            print(stderr.decode('utf-8', 'replace'))
            utils.printFail(msg="[{} : {}]".format(
                test["name"], "FAILED" if returnCode is not None
                else "TIMED OUT after {} s".format(timeoutSeconds)))
            failed.append(test["name"])
        checked.append(test["name"])

    if not checked:
        utils.printFail(msg="[Memory leak check: FAILED]")
        raise ValueError("Error Running valgrind: every test of label '{}' is disabled in CTest or links the ASan runtime".format(moduleLabel))
    if failed:
        utils.printFail(msg="[Memory leak check: FAILED]")
        errorString = "Error Running valgrind: {} of {} tests of label '{}' failed: {}".format(
            len(failed), len(checked), moduleLabel, ", ".join(failed))
        raise ValueError(errorString)

    utils.printInfo(
        msg="Checked with valgrind ({}): {}".format(
            len(checked), ", ".join(checked))
    )
    utils.printGreen(msg="[Memory leak check: PASSED]", module=moduleName)
