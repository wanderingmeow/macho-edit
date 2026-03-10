#include <stdio.h>

int test_function(void);

int main(void) {
  int v = test_function();
  printf("%d\n", v);
  return (v == 42) ? 0 : 1;
}
