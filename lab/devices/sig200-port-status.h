/* SICK SIG200 EtherNet/IP manual 8016629, tables 33 and 37. */
static EipStatus ReadPortStatus(
    CipInstance *const instance,
    CipMessageRouterRequest *const request,
    CipMessageRouterResponse *const response,
    struct sockaddr *originator,
    const int session) {
  (void) originator;
  (void) session;

  const EipUint32 port = instance->instance_number;
  response->reply_service = 0x80 | request->service;
  response->size_of_additional_status = 0;
  response->data_length = 0;
  if (request->request_path.attribute_number != 0 || request->request_path_size != 0) {
    response->general_status = kCipErrorInvalidParameter;
    return kEipStatusOkSend;
  }

  EipUint8 status[25] = {
    [0] = 1, [4] = port, [5] = 4, [6] = 0x90, [18] = 1, [22] = 1,
  };
  if (port == 1) {
    status[5] = 0;    /* Running */
    status[7] = 1;    /* Process input valid */
    status[9] = 0x11; /* IO-Link 1.1 */
    status[10] = 3;   /* COM3 */
    status[11] = 16;  /* 1.6 ms */
    status[12] = 0x03;
    status[13] = 0x28;
    status[14] = 0x12;
    status[15] = 0x34;
    status[16] = 0x56;
  }
  memcpy(response->data, status, sizeof(status));
  response->data_length = sizeof(status);
  response->general_status = kCipErrorSuccess;
  return kEipStatusOkSend;
}

static EipStatus InitializeSig200PortStatus(void) {
  CipClass *io_link = CreateCipClass(0x96, 0, 7, 0, 0, 0, 1, 4,
                                   "SIG200 IO-Link Device", 1, NULL);
  if (io_link == NULL) {
    return kEipStatusError;
  }
  InsertService(io_link, 0x36, ReadPortStatus, "PortStatus");
  return kEipStatusOk;
}
