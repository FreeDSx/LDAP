<?php

declare(strict_types=1);

use Tests\Support\FreeDSx\Ldap\IsolatedTestRun;

require __DIR__ . '/../../vendor/autoload.php';

$given = $_SERVER['argv'] ?? [];
$arguments = is_array($given)
    ? array_values(array_filter(
        array_slice(
            $given,
            1,
        ),
        is_string(...),
    ))
    : [];

exit((new IsolatedTestRun())->run($arguments));
