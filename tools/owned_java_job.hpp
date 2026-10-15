#pragma once
#include <Windows.h>
namespace owned_java {
struct KillOnCloseJob {
    HANDLE handle{};
    bool Attach(HANDLE child){
        handle=CreateJobObjectW(nullptr,nullptr);if(!handle)return false;
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limit{};limit.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        return SetInformationJobObject(handle,JobObjectExtendedLimitInformation,&limit,sizeof(limit))&&AssignProcessToJobObject(handle,child);
    }
    ~KillOnCloseJob(){if(handle)CloseHandle(handle);}
    KillOnCloseJob()=default;
    KillOnCloseJob(const KillOnCloseJob&)=delete;
    KillOnCloseJob& operator=(const KillOnCloseJob&)=delete;
};
}
