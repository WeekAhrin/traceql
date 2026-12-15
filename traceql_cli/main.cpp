#include "traceql_cli/cli_runner.h"

#include <iostream>
#include <string>

int main(int argc, char **argv) {
    traceql::CliOptions opts;
    bool show_help = false;
    std::string error_out;

    if (!traceql::parseCliArgs(argc, argv, opts, show_help, error_out)) {
        std::cerr << "[traceql] error: " << error_out << "\n\n";
        traceql::printCliUsage(argv[0]);
        return 1;
    }
    if (show_help) {
        traceql::printCliUsage(argv[0]);
        return 0;
    }

    return traceql::runCli(opts);
}
