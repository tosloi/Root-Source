#pragma once
#include "scanner/JournalChecks.hpp"
#include "scanner/ContextObservations.hpp"
#include <charconv>

namespace scanner {
// A journal basename has no resolved path, process identity or execution provenance.
inline void RecordJournalContext(ScanSummary& summary, uint32_t pid, const UsnJournalRecord& record) {
    constexpr std::string_view prefix = ".attach_pid";
    if (record.fileName.starts_with(prefix) || record.extension == prefix) {
        if (!record.fileName.starts_with(prefix)) return;
        const auto suffix = std::string_view(record.fileName).substr(prefix.size());
        uint32_t namedPid = 0;
        const auto parsed = std::from_chars(suffix.data(), suffix.data()+suffix.size(), namedPid);
        if (suffix.empty() || parsed.ec != std::errc{} || parsed.ptr != suffix.data()+suffix.size() ||
            !namedPid || !pid || namedPid != pid) return;
        RecordContextObservation(summary, "USN attach-request filename reference: " + record.fileName +
            (record.volume.empty() ? "" : " on " + record.volume) +
            " at " + record.timestampStr +
            ". A matching numeric PID in a basename does not establish this process lifetime, an accepted attach request, agent loading or an external writer");
        return;
    }
    if (!record.isDeleted && !record.isRenamed) return;
    RecordContextObservation(summary, std::string("USN Journal: ") +
        (record.isDeleted ? "Deleted " : "Renamed ") + record.extension + " file record: " +
        record.fileName + (record.volume.empty() ? "" : " on " + record.volume) + " at " + record.timestampStr +
        ". Basename-only history has no identity link to the selected process or a memory artifact; ordinary installation, updates and cleanup can produce it");
}
}
