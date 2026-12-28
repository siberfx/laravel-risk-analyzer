<?php

namespace Siberfx\RiskAnalyzer\Code;

/**
 * Where a value ends up. A sanitizer only makes a value safe for some sinks:
 * htmlspecialchars() protects a page, not a SQL string. Values are bits, so a
 * set of sinks fits in an int.
 */
enum Sink: int
{
    case Sql = 1;
    case Shell = 2;
    case Path = 4;
    case Html = 8;
    case Url = 16;
    case Code = 32;

    /** Every sink. */
    public const int ALL = 63;
}
