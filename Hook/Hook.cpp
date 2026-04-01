
#include <windows.h>
#include <iostream>
#include <tlhelp32.h>
#include <vector>

using is_password_correct_ptr = bool(*)(const char* password);


typedef struct ModuleBase
{
	uintptr_t base_address;
	DWORD size;
};

typedef struct Process
{	
	HANDLE handle;
	std::unique_ptr<ModuleBase> base;
};

DWORD get_process_pid_by_name(const char* process_name)
{
	HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
	PROCESSENTRY32 process_entry;
	process_entry.dwSize = sizeof(PROCESSENTRY32);

	Process32First(snapshot, &process_entry);
	do {
		if (strcmp(process_name, process_entry.szExeFile) == 0) {
			CloseHandle(snapshot);
			return process_entry.th32ProcessID;
		}
	} while (Process32Next(snapshot, &process_entry));

	return 0;
}

ModuleBase get_process_base(DWORD pid)
{
	HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
	MODULEENTRY32 module;
	module.dwSize = sizeof(MODULEENTRY32);
	ModuleBase base{};

	if (Module32First(snapshot, &module)) {
		CloseHandle(snapshot);
		base.base_address = reinterpret_cast<uintptr_t>(module.modBaseAddr);
		base.size = module.modBaseSize;
	}

	return base;
}


uintptr_t find_signature(Process* process, std::vector<BYTE> signature)
{
	std::unique_ptr<BYTE[]> data = std::make_unique<BYTE[]>(process->base->size);
	if (!ReadProcessMemory(
		process->handle,
		reinterpret_cast<LPVOID>(process->base->base_address),
		data.get(),
		process->base->size,
		nullptr))
	{
		return 0;
	}

	for (uintptr_t i = 0; i < process->base->size - signature.size(); i++) {

		bool found = true;
		for (uintptr_t j = 0; j < signature.size(); j++) {
			if (signature.at(j) != 0x00 &&
				signature[j] != data[i + j])
			{	
				found = false;
				break;
			}
		}

		if (found) {
			return process->base->base_address + i;
		}
	}

	return 0;
}


unsigned char shellcode[] = {0xB0, 0x01, 0xC3};

void hook(HANDLE handle, is_password_correct_ptr target)
{
	DWORD old_protect;

	VirtualProtectEx(handle, reinterpret_cast<LPVOID>(target), 12, PAGE_EXECUTE_READWRITE, &old_protect);
	LPVOID mem = VirtualAllocEx(handle, nullptr, 32, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
	WriteProcessMemory(handle, mem, shellcode, sizeof(shellcode), nullptr);

	BYTE patch[12];
	patch[0] = 0x48;
	patch[1] = 0xB8;

	uintptr_t addr = reinterpret_cast<uintptr_t>(mem);
	memcpy(patch + 2, &addr, sizeof(addr));

	patch[10] = 0xFF;
	patch[11] = 0xE0;

	WriteProcessMemory(handle, target, patch, sizeof(patch), nullptr);
	VirtualProtectEx(handle, reinterpret_cast<LPVOID>(target), 12, old_protect, &old_protect);
}


int main()
{

    std::string process_name;

	std::cout << "Enter the process name: ";
	std::cin >> process_name;

	DWORD pid = get_process_pid_by_name(process_name.c_str());

	for (;pid == 0; pid = get_process_pid_by_name(process_name.c_str())) {
		std::cout << "Waiting for open: " << process_name << std::endl;
		Sleep(1000);
	}

	auto base = std::make_unique<ModuleBase>(get_process_base(pid));
	if (base->base_address == -1) {
		std::cout << "Failed getting base address";
		return 1;
	}

	auto process = std::make_unique<Process>();
	process->base = std::move(base);
	process->handle = OpenProcess(PROCESS_ALL_ACCESS, false, pid);


	std::vector<BYTE> signature = {
	0x48, 0x89, 0xE5,
	0x48, 0x83, 0xEC, 0x20
	};

	auto orig_func =
		reinterpret_cast<is_password_correct_ptr>(process->base->base_address + 0x15E0);

	hook(process->handle, orig_func);

	return 0;

}

