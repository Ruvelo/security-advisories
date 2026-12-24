<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAdvisories\Cli;

use RuntimeException;

/**
 * A command line that can't be run: an unknown option, a bad value.
 *
 * @internal
 */
final class Usage extends RuntimeException
{
}
