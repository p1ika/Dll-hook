#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <string.h>
#include <winbase.h>
#include <stdio.h>


HANDLE getHandle(DWORD pid) {
	HANDLE handle = OpenProcess(PROCESS_ALL_ACCESS, TRUE, pid); //get Handle for a process.
	if (handle == NULL) {
		printf("error getting process pid: %d\n", GetLastError());
	}
	return handle;
}

HANDLE getThreadHandle(HANDLE phandle, LPVOID pathAddress, LPVOID function) {
	HANDLE threadHandle = CreateRemoteThread(phandle,  //lunch thread in process to loadlibrary with pointer to path.
		NULL,
		0,
		(LPTHREAD_START_ROUTINE)function,
		pathAddress,
		0, NULL);


	if (threadHandle == NULL) {
		printf("Erorr create the thread ERROR: %d\n", GetLastError());
	}
	return threadHandle;
}

LPVOID getAllocatedSpace(HANDLE phandle, char* path) {
	LPVOID pSpace = VirtualAllocEx(phandle, //get memory to write in.
		NULL,
		strlen(path) + 1,
		MEM_COMMIT | MEM_RESERVE,
		PAGE_EXECUTE_READWRITE);


	if (pSpace == NULL) {
		printf("Error alocating space. Erorr: %d\n", GetLastError());
		return NULL;
	}
	SIZE_T nSize;
	BOOL data = WriteProcessMemory(phandle, pSpace, (LPCVOID)path, strlen(path) + 1, &nSize); //write path into the memory.

	if (data == 0) {
		printf("Error writing into memory. Error: %d", GetLastError());
		return NULL;
	}
	printf("Wrote %d bytes\n", nSize);
	return pSpace;

}


BOOL cleanMemory(HANDLE phandle, LPVOID vitualMemory) {
	BOOL cleaned = VirtualFreeEx(phandle, vitualMemory, 0, MEM_RELEASE);

}

LPVOID getInjectFunc() {
	HMODULE handle = GetModuleHandleA("kernel32.dll");
	FARPROC address = GetProcAddress(handle, "LoadLibraryA");
	if (address == NULL) {
		printf("Error getting address: Error: %d", GetLastError());
	}
	return (LPVOID)address;

}


int main() {
	char path[] = "C:\\Cyber\\C_cyber_practice\\TaskMangerHookFinalExersice\\HookTaskManger\\HookTaskManger\\process.dll";



	int pid = 0;
	printf("Enter a Pid:\n");
	scanf("%d", &pid);
	HANDLE phandle = getHandle(pid);
	while (phandle == NULL) {
		printf("invalid pid enter new one\n");
		scanf("%d", &pid);
		phandle = getHandle(pid);
	}

	printf("sucsess\n");
	if (phandle != NULL) {
		LPVOID virtualMemory = getAllocatedSpace(phandle, path);
		if (virtualMemory != NULL) {
			LPVOID fp = getInjectFunc();
			HANDLE hThread = getThreadHandle(phandle, virtualMemory, fp);
			WaitForSingleObject(hThread, 5000);
			cleanMemory(phandle, virtualMemory);
			CloseHandle(hThread);

		}


	}
	CloseHandle(phandle);

}