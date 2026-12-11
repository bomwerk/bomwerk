#include "cJSON.h"

int main(void)
{
  return cJSON_Version()[0] == '1' ? 0 : 1;
}
