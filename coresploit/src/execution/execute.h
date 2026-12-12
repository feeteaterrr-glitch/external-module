#pragma once

#include "attachment/attach.h"

#include <string>

class executor_t final
{
public:
    explicit executor_t(attachment_t& attachment);

    bool execute(const std::string& source, std::string& error);

private:
    attachment_t& attachment;
    bool environment_initialized = false;
};
