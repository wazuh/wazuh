/* Zig does not ship the runtime of __builtin_cpu_supports(). Only librpm uses it, to choose the x86-64 level of the
 * packages to install, and the agent just reads the database: report no features. */
#pragma GCC visibility push(hidden)
unsigned int __cpu_model[4];
unsigned int __cpu_features2[3];
int __cpu_indicator_init(void)
{
    return 0;
}
