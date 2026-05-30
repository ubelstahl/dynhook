# DynHook
x86 Dynamic Relocation Hooking Library for Unix & Unix-Like Operating Systems.

## Usage 
```c
#include <stdio.h>
#include <dlfcn.h>
#include <dynhook.h>

DynHook_t hook;

typedef void ( *somefunc_t )( int var1 );
void somefunc_hook ( int var1 ) {
    printf( "Works\n" );
    ( ( somefunc_t )hook->original )( var1 );
    DynHook_free( hook );
}

void main () {
    void *handle = dlopen( "somelib.so", 1 );
    hook = DynHook_new( handle, "somefunc", ( void* )somefunc_hook );
}
```
## Usage (with macros)
```c
#include <stdio.h>
#include <dlfcn.h>
#include <dynhook.h>

DynHook_DefHook( void, somefunc, int var1 ) {
    printf( "Works\n" );
    DynHook_Super( somefunc, var1 );
    DynHook_Stop( somefunc );
}

void main () {
    void *handle = dlopen( "somelib.so", 1 );
    DynHook_Start( handle, "somefunc", somefunc );
}
```
